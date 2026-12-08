"""Telling the user what happened: terminal, macOS notifications, dialogs, log, dashboard."""

from __future__ import annotations

import json
import logging
import queue
import subprocess
import sys
import threading
import time
from collections import deque

from llmantivirus.config import Config
from llmantivirus.models import Incident

log = logging.getLogger("llmantivirus")

STATUS_ICON = {"done": "✔", "dry_run": "◌", "skipped": "–", "failed": "✘"}
SEVERITY_COLOR = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[1;33m",
                  "low": "\033[36m", "info": "\033[37m"}
RESET, DIM, BOLD = "\033[0m", "\033[2m", "\033[1m"


class EventBus:
    """Fan-out of live events to dashboard subscribers."""

    def __init__(self, keep: int = 150):
        self._subs: list[queue.Queue] = []
        self._lock = threading.Lock()
        self._recent: deque[dict] = deque(maxlen=keep)

    @staticmethod
    def activity_line(event: dict) -> dict | None:
        """The one-line form of an event for the dashboard's activity log, if it has one."""
        if event.get("type") == "log":
            return {"ts": event["ts"], "level": event.get("level", "info"), "message": event.get("message", "")}
        if event.get("type") == "incident" and not event.get("update"):
            inc = event.get("incident") or {}
            return {"ts": event["ts"], "level": "warning",
                    "message": f"Incident {inc.get('id')}: {inc.get('title')} ({inc.get('status')})"}
        return None

    def recent(self) -> list[dict]:
        """Activity lines so far, oldest first, so a freshly opened dashboard isn't blank."""
        with self._lock:
            return list(self._recent)

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=200)
        with self._lock:
            self._subs.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subs:
                self._subs.remove(q)

    def publish(self, event: dict) -> None:
        event.setdefault("ts", time.time())
        line = self.activity_line(event)
        with self._lock:
            if line:
                self._recent.append(line)
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait(event)
            except queue.Full:
                pass


def _osascript(lines: list[str], args: list[str], timeout: float | None = 10) -> str | None:
    """Run AppleScript with user text passed as argv, so names can't inject script."""
    cmd = ["osascript"]
    for ln in lines:
        cmd += ["-e", ln]
    cmd += args
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip() if r.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def headline(inc: Incident) -> str:
    v = inc.verdict
    if inc.status in ("mitigated", "partial"):
        return "Threat neutralized" if inc.status == "mitigated" else "Threat partly contained"
    if inc.status == "needs_approval":
        return "Threat found — your approval needed" if v.verdict == "malicious" else "Suspicious activity — review needed"
    if inc.status == "dry_run":
        return "Threat found (dry run — nothing changed)"
    return "Suspicious activity detected" if v.verdict != "malicious" else "Threat detected"


def action_lines(inc: Incident) -> list[str]:
    return [f"{STATUS_ICON.get(a.status, '?')} {a.detail}" for a in inc.actions]


def pending_lines(inc: Incident) -> list[str]:
    if inc.actions:
        return []
    return [f"• {p.action.replace('_', ' ')} → {inc.finding.artifact(p.target).describe()}"
            for p in inc.planned if inc.finding.artifact(p.target)]


class Alerter:
    def __init__(self, cfg: Config, bus: EventBus | None = None, console: bool = True):
        self.cfg = cfg
        self.bus = bus or EventBus()
        self.console = console
        self.color = sys.stdout.isatty()
        self._lock = threading.Lock()
        self.dashboard_url: str | None = None

    # ------------------------------------------------------------- outputs
    def _c(self, code: str, text: str) -> str:
        return f"{code}{text}{RESET}" if self.color else text

    def _write_event(self, event: dict) -> None:
        try:
            self.cfg.home.mkdir(parents=True, exist_ok=True)
            with open(self.cfg.events_path, "a") as f:
                f.write(json.dumps(event, default=str) + "\n")
        except OSError:
            pass

    def info(self, message: str, level: str = "info") -> None:
        event = {"type": "log", "level": level, "message": message, "ts": time.time()}
        self._write_event(event)
        self.bus.publish(event)
        if self.console:
            with self._lock:
                stamp = time.strftime("%H:%M:%S")
                color = {"warning": "\033[33m", "error": "\033[31m"}.get(level, DIM)
                print(self._c(color, f"[{stamp}] {message}"), flush=True)

    def incident(self, inc: Incident, update: bool = False) -> None:
        self._write_event({"type": "incident", "update": update, "incident": inc.to_dict()})
        self.bus.publish({"type": "incident", "update": update, "incident": inc.to_dict()})
        if self.console:
            self._print(inc)
        if self.cfg.notify:
            self._notify(inc)
        if self.cfg.modal_alerts and not update and inc.status in ("mitigated", "partial") \
                and inc.severity in ("critical", "high"):
            threading.Thread(target=self._modal, args=(inc,), daemon=True).start()

    # ----------------------------------------------------------- terminal
    def _print(self, inc: Incident) -> None:
        v, f = inc.verdict, inc.finding
        sev = self._c(SEVERITY_COLOR.get(inc.severity, ""), f" {inc.severity.upper()} ")
        who = {"llm": f"Claude ({v.model})", "cache": "Claude (cached verdict)", "signature": "signature match",
               "heuristic": "LLM Antivirus rules"}.get(v.source, v.source)
        lines = [
            "",
            f"{sev} {self._c(BOLD, headline(inc))}: {v.threat_name}  {self._c(DIM, inc.id)}",
            f"  {f.title}",
            f"  Verdict: {v.verdict} ({v.confidence:.0%} confidence, {who}) · rule score {f.score}/100",
        ]
        if v.summary:
            lines.append(f"  Why: {v.summary}")
        if v.injection_detected:
            lines.append(self._c("\033[35m", "  ⚠ The sample contained text trying to manipulate the AI analyst."))
        if inc.actions:
            lines.append(self._c(BOLD, "  Actions taken:"))
            lines += [f"    {ln}" for ln in action_lines(inc)]
        elif inc.planned:
            lines.append(self._c(BOLD, "  Recommended actions (not yet taken):"))
            lines += [f"    {ln}" for ln in pending_lines(inc)]
            lines.append(f"    Approve with: llmantivirus incidents approve {inc.id}")
        if v.user_steps:
            lines.append(self._c(BOLD, "  What you should do:"))
            lines += [f"    {i}. {s}" for i, s in enumerate(v.user_steps, 1)]
        if any(a.reversible and a.status == "done" for a in inc.actions):
            lines.append(self._c(DIM, f"  False alarm? Undo with: llmantivirus incidents revert {inc.id}"))
        with self._lock:
            print("\n".join(lines), flush=True)

    # ------------------------------------------------------- notifications
    def _notify(self, inc: Incident) -> None:
        done = [a for a in inc.actions if a.status == "done"]
        if done:
            body = "; ".join(a.label.split(":", 1)[0] for a in done[:3])
            body = f"{body}. Open LLM Antivirus for next steps."
        elif inc.planned:
            body = f"{len(inc.planned)} action(s) await your approval: llmantivirus incidents approve {inc.id}"
        else:
            body = inc.verdict.summary or inc.finding.title
        title = f"LLM Antivirus: {headline(inc)}"
        subtitle = f"{inc.verdict.threat_name} — {inc.finding.title}"[:120]
        threading.Thread(
            target=_osascript,
            args=(["on run argv",
                   'display notification (item 1 of argv) with title (item 2 of argv) subtitle (item 3 of argv) sound name "Basso"',
                   "end run"], [body[:240], title, subtitle]),
            daemon=True,
        ).start()

    def _modal(self, inc: Incident) -> None:
        v = inc.verdict
        parts = [f"{v.threat_name}\n{inc.finding.title}\n", v.summary, "", "What LLM Antivirus did:"]
        parts += [f"  {ln}" for ln in action_lines(inc)]
        if v.user_steps:
            parts += ["", "What you should do:"] + [f"  {i}. {s}" for i, s in enumerate(v.user_steps, 1)]
        message = "\n".join(parts)[:1800]
        buttons = ['"OK"'] + (['"Open Dashboard"'] if self.dashboard_url else [])
        script = ["on run argv",
                  f"display alert (item 1 of argv) message (item 2 of argv) as critical buttons {{{', '.join(buttons)}}} default button 1",
                  "return button returned of result", "end run"]
        answer = _osascript(script, [f"LLM Antivirus: {headline(inc)}", message], timeout=None)
        if answer and "Dashboard" in answer and self.dashboard_url:
            subprocess.run(["open", f"{self.dashboard_url}#{inc.id}"], check=False)

    def test(self) -> None:
        _osascript(["on run argv",
                    'display notification (item 1 of argv) with title (item 2 of argv) sound name "Glass"',
                    "end run"], ["Notifications are working.", "LLM Antivirus test alert"])

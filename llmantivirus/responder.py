"""Mitigation: turns a verdict into concrete, validated, reversible actions."""

from __future__ import annotations

import logging
import os
import time
from pathlib import Path

import psutil

from llmantivirus.collect.fileinfo import run, sha256_file
from llmantivirus.config import Config
from llmantivirus.models import ActionResult, Artifact, Finding, Incident, ProposedAction, Verdict
from llmantivirus.safety import Safety
from llmantivirus.store import Store
from llmantivirus.vault import Vault, VaultError

log = logging.getLogger("llmantivirus.responder")

ACTION_KIND = {
    "disable_persistence": "launchd",
    "suspend_process": "process",
    "kill_process": "process",
    "quarantine_file": "file",
}
# Persistence first (or launchd restarts what we kill), then processes, then files.
ORDER = ["disable_persistence", "suspend_process", "kill_process", "quarantine_file"]
VERBS = {
    "disable_persistence": "Disable launch item",
    "suspend_process": "Pause process",
    "kill_process": "Kill process",
    "quarantine_file": "Quarantine",
}


def launchd_domain(plist: str) -> str:
    return "system" if "/LaunchDaemons/" in plist else f"gui/{os.getuid()}"


def _wait_dead(p: psutil.Process, timeout: float) -> bool:
    """Wait for a killed process to go away. A zombie counts as dead: it can't run,
    it is only waiting for its parent to collect its exit status."""
    end = time.time() + timeout
    while True:
        try:
            if p.status() == psutil.STATUS_ZOMBIE:
                return True
        except psutil.NoSuchProcess:
            return True
        except psutil.Error:
            pass
        if time.time() >= end:
            return False
        time.sleep(0.05)


class Responder:
    def __init__(self, cfg: Config, safety: Safety, vault: Vault, store: Store):
        self.cfg = cfg
        self.safety = safety
        self.vault = vault
        self.store = store

    # ---------------------------------------------------------------- plan
    def playbook(self, finding: Finding) -> list[ProposedAction]:
        """Full containment: everything the finding can act on."""
        acts = []
        for a in finding.artifacts:
            if a.kind == "launchd":
                acts.append(ProposedAction("disable_persistence", a.id, "stop it from starting again"))
            elif a.kind == "process":
                acts.append(ProposedAction("kill_process", a.id, "stop the running threat"))
            elif a.kind == "file":
                acts.append(ProposedAction("quarantine_file", a.id, "neutralise the file on disk"))
        return acts

    def plan(self, finding: Finding, verdict: Verdict) -> list[ProposedAction]:
        if verdict.verdict == "benign":
            return []
        valid = [a for a in verdict.actions
                 if (art := finding.artifact(a.target)) is not None and ACTION_KIND.get(a.action) == art.kind]
        if verdict.source in ("signature", "heuristic") and verdict.verdict == "malicious":
            valid = self.playbook(finding)
        elif verdict.verdict == "malicious" and not valid:
            valid = self.playbook(finding)
        elif verdict.verdict == "suspicious" and not valid:
            valid = self.playbook(finding)  # offered to the user, never run without approval

        seen, plan = set(), []
        killed = {a.target for a in valid if a.action == "kill_process"}
        for a in sorted(valid, key=lambda x: ORDER.index(x.action)):
            if a.action == "suspend_process" and a.target in killed:
                continue  # killing makes pausing pointless
            if (a.action, a.target) not in seen:
                seen.add((a.action, a.target))
                plan.append(a)
        return plan

    def should_auto_act(self, finding: Finding, verdict: Verdict) -> bool:
        if self.cfg.mode != "auto" or verdict.verdict != "malicious":
            return False
        if verdict.source == "signature":
            return True
        if verdict.source in ("llm", "cache"):
            return verdict.confidence >= self.cfg.auto_act_confidence
        if verdict.source == "heuristic":
            return finding.score >= self.cfg.heuristic_auto_act_score
        return False

    # ------------------------------------------------------------- execute
    def execute(self, incident: Incident, actions: list[ProposedAction], *, block: bool | None = None) -> list[ActionResult]:
        """Run actions. `block` adds quarantined hashes to the blocklist (default: verdict is malicious)."""
        results = []
        malicious = incident.verdict.verdict == "malicious" if block is None else block
        for act in sorted(actions, key=lambda x: ORDER.index(x.action)):
            art = incident.finding.artifact(act.target)
            if art is None:
                continue
            label = f"{VERBS[act.action]}: {art.describe()}"
            if self.cfg.dry_run:
                results.append(ActionResult(act.action, act.target, label, "dry_run",
                                            f"Dry run — would {VERBS[act.action].lower()} {art.describe()}"))
                continue
            try:
                fn = getattr(self, f"_{act.action}")
                res = fn(art, incident, block=malicious)
            except Exception as e:  # one failure must not stop the rest of the containment
                log.exception("%s failed", act.action)
                res = ActionResult(act.action, act.target, label, "failed", f"Unexpected error: {e}")
            results.append(res)
        return results

    # ------------------------------------------------------------- actions
    def _process(self, art: Artifact) -> tuple[psutil.Process | None, str | None]:
        try:
            p = psutil.Process(art.pid)
        except (psutil.NoSuchProcess, TypeError, ValueError):
            return None, "process already exited"
        except psutil.Error as e:
            return None, f"cannot access process: {e}"
        try:
            if art.create_time and abs(p.create_time() - art.create_time) > 1.0:
                return None, "process already exited (its PID now belongs to another program)"
        except psutil.Error:
            return None, "process already exited"
        reason = self.safety.protect_process(p)
        if reason:
            return None, f"refused: {reason}"
        return p, None

    def _suspend_process(self, art: Artifact, incident: Incident, block: bool = False) -> ActionResult:
        label = f"Pause process: {art.describe()}"
        p, why = self._process(art)
        if p is None:
            return ActionResult("suspend_process", art.id, label, "skipped", why or "")
        tree = [p]
        try:
            tree += [c for c in p.children(recursive=True) if not self.safety.protect_process(c, descendant=True)]
        except psutil.Error:
            pass
        for proc in tree:
            try:
                proc.suspend()
            except psutil.Error:
                pass
        return ActionResult("suspend_process", art.id, label, "done",
                            f"Paused pid {art.pid} ({art.label}) and {len(tree) - 1} child process(es); "
                            "it can be resumed if this is a false alarm", reversible=True)

    def _kill_process(self, art: Artifact, incident: Incident, block: bool = False) -> ActionResult:
        label = f"Kill process: {art.describe()}"
        p, why = self._process(art)
        if p is None:
            return ActionResult("kill_process", art.id, label, "skipped", why or "")
        try:
            children = [c for c in p.children(recursive=True) if not self.safety.protect_process(c, descendant=True)]
        except psutil.Error:
            children = []
        # Freeze the whole tree first so nothing can spawn replacements mid-kill.
        for proc in [p] + children:
            try:
                proc.suspend()
            except psutil.Error:
                pass
        for proc in children[::-1] + [p]:
            try:
                proc.kill()
            except psutil.NoSuchProcess:
                pass
            except psutil.AccessDenied:
                if proc is p:
                    return ActionResult("kill_process", art.id, label, "failed",
                                        "Permission denied (it runs as another user; re-run LLM Antivirus with sudo to kill it)")
        if not _wait_dead(p, timeout=3):
            return ActionResult("kill_process", art.id, label, "failed", f"pid {art.pid} did not exit")
        return ActionResult("kill_process", art.id, label, "done",
                            f"Killed pid {art.pid} ({art.label})"
                            + (f" and {len(children)} child process(es)" if children else ""))

    def _quarantine_file(self, art: Artifact, incident: Incident, block: bool = False) -> ActionResult:
        label = f"Quarantine: {art.path}"
        path = Path(art.path or "")
        if not art.path or not (path.exists() or path.is_symlink()):
            return ActionResult("quarantine_file", art.id, label, "skipped", "file is already gone")
        reason = self.safety.protect_path(path)
        if reason:
            return ActionResult("quarantine_file", art.id, label, "skipped", f"refused: {reason}")
        note = ""
        if art.sha256 and path.is_file():
            current = sha256_file(path)
            if current and current != art.sha256:
                note = " (the file changed since it was analysed)"
        try:
            meta = self.vault.quarantine(path, incident_id=incident.id, reason=incident.verdict.threat_name,
                                         sha256=art.sha256)
        except VaultError as e:
            return ActionResult("quarantine_file", art.id, label, "failed", str(e))
        if block and art.sha256:
            self.store.set_hash(art.sha256, "block", f"{incident.id}: {incident.verdict.threat_name}")
        return ActionResult("quarantine_file", art.id, label, "done",
                            f"Moved {path} to the quarantine vault as {meta['id']}{note}",
                            reversible=True, vault_id=meta["id"])

    def _disable_persistence(self, art: Artifact, incident: Incident, block: bool = False) -> ActionResult:
        job = art.extra.get("label") or art.label
        label = f"Disable launch item: {job}"
        plist = art.path or ""
        if not plist or not Path(plist).exists():
            return ActionResult("disable_persistence", art.id, label, "skipped", "launch item is already gone")
        reason = self.safety.protect_path(plist)
        if reason:
            return ActionResult("disable_persistence", art.id, label, "skipped", f"refused: {reason}")
        domain = launchd_domain(plist)
        if domain == "system" and os.geteuid() != 0:
            return ActionResult("disable_persistence", art.id, label, "failed",
                                f"{plist} is a system-wide LaunchDaemon; administrator rights are needed "
                                f"(run: sudo llmantivirus incidents approve {incident.id})")
        r = run(["launchctl", "bootout", domain, plist], timeout=20)
        unloaded = bool(r and r.returncode == 0)
        try:
            meta = self.vault.quarantine(plist, incident_id=incident.id, reason=incident.verdict.threat_name,
                                         kind="launchd", extra={"domain": domain, "label": job, "was_loaded": unloaded})
        except VaultError as e:
            return ActionResult("disable_persistence", art.id, label, "failed",
                                ("Unloaded it, but " if unloaded else "") + str(e))
        how = "Unloaded it from launchd and moved" if unloaded else "Moved"
        return ActionResult("disable_persistence", art.id, label, "done",
                            f"{how} {plist} to the quarantine vault as {meta['id']} so it can't start again",
                            reversible=True, vault_id=meta["id"])

    # ---------------------------------------------------------------- undo
    def restore(self, vid: str, force: bool = False) -> dict:
        """Restore one vault item (and reload it into launchd if it was a running job)."""
        meta = self.vault.restore(vid, force=force)
        if meta.get("sha256"):
            self.store.set_hash(meta["sha256"], "allow", f"restored from {vid}")
        extra = meta.get("extra") or {}
        if meta.get("kind") == "launchd" and extra.get("was_loaded"):
            run(["launchctl", "bootstrap", extra.get("domain") or launchd_domain(meta["restored_to"]),
                 meta["restored_to"]], timeout=20)
        return meta

    def revert(self, incident: Incident) -> list[str]:
        """Undo everything reversible for an incident the user says is a false alarm."""
        notes = []
        for res in incident.actions:
            if res.status != "done":
                continue
            if res.vault_id:
                try:
                    meta = self.restore(res.vault_id, force=True)
                    notes.append(f"Restored {meta['restored_to']}")
                except VaultError as e:
                    notes.append(f"Could not restore {res.vault_id}: {e}")
            elif res.action == "suspend_process":
                art = incident.finding.artifact(res.target)
                try:
                    p = psutil.Process(art.pid)
                    for c in [p] + p.children(recursive=True):
                        c.resume()
                    notes.append(f"Resumed pid {art.pid}")
                except (psutil.Error, AttributeError):
                    notes.append("Paused process no longer exists")
            elif res.action == "kill_process":
                notes.append(f"{res.label} cannot be undone; restart the program if you need it")
        for art in incident.finding.artifacts:
            if art.sha256:
                self.store.set_hash(art.sha256, "allow", f"false alarm: {incident.id}")
        return notes

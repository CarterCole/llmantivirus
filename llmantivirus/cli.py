"""Command-line interface: `llmantivirus scan`, `llmantivirus monitor`, `llmantivirus incidents`, ..."""

from __future__ import annotations

import argparse
import json
import logging
import os
import plistlib
import shutil
import subprocess
import sys
import time
from pathlib import Path

from llmantivirus import __version__
from llmantivirus.config import default_config_path, load_config


def _app(args, console: bool = True):
    from llmantivirus.engine import build_app

    overrides = {}
    if getattr(args, "no_llm", False):
        overrides["use_llm"] = False
    if getattr(args, "mode", None):
        overrides["mode"] = args.mode
    if getattr(args, "dry_run", False):
        overrides["dry_run"] = True
    if getattr(args, "no_notify", False):
        overrides["notify"] = False
        overrides["modal_alerts"] = False
    cfg = load_config(args.config, **overrides)
    return build_app(cfg, console=console)


def _when(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


# ------------------------------------------------------------------- scan
def cmd_scan(args) -> int:
    from llmantivirus.scanner import run_scan

    app = _app(args, console=not args.json)
    paths = [Path(p).expanduser() for p in args.paths] or app.cfg.expand(app.cfg.watch_paths)
    say = (lambda m: None) if args.json else (lambda m: print(m, flush=True))
    if not args.json:
        analyst = f"Claude ({app.cfg.model})" if app.analyst.available else f"rules only — {app.analyst.disabled_reason}"
        print(f"LLM Antivirus {__version__} · mode: {app.cfg.mode}{' (dry run)' if app.cfg.dry_run else ''} · analyst: {analyst}")
    report = run_scan(app, paths, processes=not args.no_processes, persistence=not args.no_persistence,
                      volumes=not args.paths, progress=say)
    malicious = [i for i in report.incidents if i.verdict.verdict == "malicious"]
    if args.json:
        print(json.dumps({
            "processes": report.processes, "launch_items": report.launch_items, "files": report.files,
            "findings": [{"title": f.title, "score": f.score, "kind": f.kind} for f in report.findings],
            "incidents": [i.to_dict() for i in report.incidents],
        }, indent=2, default=str))
    else:
        flagged = [f for f in report.findings if f.score > 0]
        print(f"\nScanned {report.processes} processes, {report.launch_items} launch items and "
              f"{report.files} files in {report.finished - report.started:.1f}s.")
        print(f"Rules flagged {len(flagged)} item(s); {len(report.incidents)} became incidents "
              f"({len(malicious)} malicious).")
        if not report.incidents:
            print("✔ No threats found.")
        elif app.analyst.stats["calls"]:
            s = app.analyst.stats
            print(f"Claude analyses: {s['calls']} ({s['input_tokens']} input / {s['output_tokens']} output tokens).")
    return 2 if malicious else (1 if report.incidents else 0)


# ---------------------------------------------------------------- monitor
def cmd_monitor(args) -> int:
    from llmantivirus.dashboard import Dashboard
    from llmantivirus.monitor import Monitor
    from llmantivirus.scanner import run_scan

    app = _app(args)
    mon = Monitor(app)
    if app.cfg.dashboard and not args.no_dashboard:
        dash = Dashboard(app, args.port or app.cfg.dashboard_port, monitor=mon,
                         scan_fn=lambda: run_scan(app, [], processes=True, persistence=True, volumes=True,
                                                  progress=lambda m: app.alerter.info(m)))
        try:
            dash.start()
            app.alerter.dashboard_url = dash.url
            app.alerter.info(f"Dashboard: {dash.url}")
            if args.open:
                subprocess.run(["open", dash.url], check=False)
        except OSError as e:
            app.alerter.info(f"Dashboard not started (port {dash.port}: {e.strerror})", level="warning")
    mon.run_forever()
    return 0


def cmd_dashboard(args) -> int:
    from llmantivirus.dashboard import Dashboard
    from llmantivirus.scanner import run_scan

    app = _app(args)
    dash = Dashboard(app, args.port or app.cfg.dashboard_port,
                     scan_fn=lambda: run_scan(app, [], progress=lambda m: app.alerter.info(m)))
    dash.start()
    app.alerter.dashboard_url = dash.url
    print(f"LLM Antivirus dashboard: {dash.url}  (Ctrl-C to stop)")
    if args.open:
        subprocess.run(["open", dash.url], check=False)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        return 0


# -------------------------------------------------------------- incidents
def cmd_incidents(args) -> int:
    app = _app(args)
    verb = args.verb or "list"
    if verb == "list":
        incidents = app.store.list_incidents(args.limit)
        if not args.all:
            incidents = [i for i in incidents if i.status not in ("dismissed", "reverted")]
        if not incidents:
            print("No incidents.")
            return 0
        for i in incidents:
            print(f"{i.id}  {_when(i.created)}  {i.severity:<8} {i.status:<15} {i.title}")
        return 0
    if not args.id:
        print(f"usage: llmantivirus incidents {verb} INCIDENT_ID", file=sys.stderr)
        return 2
    try:
        if verb == "show":
            inc = app.store.get_incident(args.id)
            if inc is None:
                raise KeyError(args.id)
            app.alerter._print(inc)
            for n in inc.notes:
                print(f"  Note: {n}")
            print("  Rule matches:")
            for h in inc.finding.hits:
                print(f"    {h.score:+4d}  {h.detail}")
            if inc.verdict.reasoning:
                print(f"  Reasoning: {inc.verdict.reasoning}")
            return 0
        if verb == "approve":
            app.engine.approve(args.id)
        elif verb == "dismiss":
            app.engine.dismiss(args.id)
        elif verb == "revert":
            inc = app.engine.revert(args.id)
            for n in inc.notes[-5:]:
                print(f"  {n}")
    except KeyError:
        print(f"No incident {args.id}", file=sys.stderr)
        return 1
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 1
    return 0


# ------------------------------------------------------------- quarantine
def cmd_quarantine(args) -> int:
    from llmantivirus.vault import VaultError

    app = _app(args)
    verb = args.verb or "list"
    try:
        if verb == "list":
            items = app.vault.list()
            if not items:
                print("The quarantine vault is empty.")
            for q in items:
                print(f"{q['id']}  {_when(q['quarantined_at'])}  {q['state']:<11} {q['original_path']}  ({q.get('reason', '')})")
            return 0
        if not args.id:
            print(f"usage: llmantivirus quarantine {verb} QUARANTINE_ID", file=sys.stderr)
            return 2
        if verb == "restore":
            meta = app.responder.restore(args.id, force=args.force)
            print(f"Restored {meta['restored_to']} (its hash is now allowlisted).")
        elif verb == "purge":
            meta = app.vault.get(args.id)
            if meta is None:
                raise VaultError(f"No quarantined item {args.id}")
            if not args.yes:
                print(f"This permanently deletes the quarantined copy of {meta['original_path']} and cannot be undone.\n"
                      f"Re-run with --yes to confirm: llmantivirus quarantine purge {args.id} --yes")
                return 1
            app.vault.purge(args.id)
            print(f"Permanently deleted the quarantined copy of {meta['original_path']}.")
    except VaultError as e:
        print(str(e), file=sys.stderr)
        return 1
    return 0


# ----------------------------------------------------------------- extras
def cmd_eicar(args) -> int:
    from llmantivirus.heuristics import EICAR

    path = Path(args.path or "~/Downloads/llmantivirus-eicar-test.com").expanduser()
    path.write_bytes(EICAR)
    print(f"Wrote the harmless EICAR antivirus test file to {path}.\n"
          f"A running `llmantivirus monitor` should quarantine it within a few seconds; or run: llmantivirus scan {path}")
    return 0


def cmd_test_alert(args) -> int:
    app = _app(args)
    app.alerter.test()
    print("Sent a test notification. If none appeared, allow notifications for Script Editor in "
          "System Settings → Notifications.")
    return 0


def cmd_doctor(args) -> int:
    from llmantivirus import launchagent
    from llmantivirus.analyst import credentials_available

    cfg = load_config(args.config)
    ok = True

    def line(good: bool | None, text: str):
        nonlocal ok
        mark = {True: "✔", False: "✘", None: "•"}[good]
        ok = ok and good is not False
        print(f"  {mark} {text}")

    print(f"LLM Antivirus {__version__} on Python {sys.version.split()[0]}")
    cfg_path = Path(args.config).expanduser() if args.config else default_config_path()
    line(None, f"config: {cfg_path}{'' if cfg_path.exists() else ' (not created; using defaults)'}")
    line(None, f"data: {cfg.home}   mode: {cfg.mode}   model: {cfg.model}")
    for tool in ("codesign", "spctl", "osascript", "launchctl", "xattr"):
        line(shutil.which(tool) is not None, f"{tool} available")
    try:
        import psutil  # noqa: F401
        import watchdog  # noqa: F401
        line(True, "psutil and watchdog installed")
    except ImportError as e:
        line(False, f"missing dependency: {e.name}")
    if not cfg.use_llm:
        line(None, "LLM analysis turned off in config")
    elif credentials_available():
        line(True, "Anthropic credentials found")
        if args.ping:
            import anthropic
            try:
                r = anthropic.Anthropic().messages.create(model=cfg.model, max_tokens=64,
                                                          messages=[{"role": "user", "content": "Reply with OK."}])
                line(True, f"API reachable with model {r.model}")
            except anthropic.APIError as e:
                line(False, f"API call failed: {e}")
    else:
        line(False, "no Anthropic credentials: run `ant auth login` (or export ANTHROPIC_API_KEY); "
                    "LLM Antivirus falls back to rules only")
    for p in cfg.expand(cfg.watch_paths):
        if not p.exists():
            line(None, f"{p} does not exist")
            continue
        try:
            next(os.scandir(p), None)
            line(True, f"can read {p}")
        except PermissionError:
            line(False, f"cannot read {p}: allow your terminal in System Settings → Privacy & Security → Files and Folders")
    state = launchagent.status()
    line(None, f"login agent: {state or 'not installed (llmantivirus install-agent)'}")
    return 0 if ok else 1


def cmd_install_agent(args) -> int:
    from llmantivirus import launchagent

    if args.print:
        sys.stdout.write(plistlib.dumps(launchagent.build_plist(config=args.config)).decode())
        return 0
    path = launchagent.install(config=args.config)
    print(f"Installed {path}; the monitor now starts at login (logs: {launchagent.LOG_DIR / 'llmantivirus.log'}).")
    return 0


def cmd_uninstall_agent(args) -> int:
    from llmantivirus import launchagent

    print("Removed the login agent." if launchagent.uninstall() else "The login agent was not installed.")
    return 0


# ----------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="llmantivirus", description="LLM-assisted antivirus and threat monitor for macOS")
    p.add_argument("--config", help="path to config.toml (default ~/.config/llmantivirus/config.toml)")
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    p.add_argument("--version", action="version", version=f"llmantivirus {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def policy(sp):
        sp.add_argument("--mode", choices=["auto", "monitor"], help="auto: act on confirmed threats; monitor: alert only")
        sp.add_argument("--dry-run", action="store_true", help="report what would be done without doing it")
        sp.add_argument("--no-llm", action="store_true", help="use rules only; send nothing to Claude")
        sp.add_argument("--no-notify", action="store_true", help="no macOS notifications or dialogs")

    s = sub.add_parser("scan", help="scan processes, launch items and files now")
    s.add_argument("paths", nargs="*", help="files/folders to scan (default: the watched folders)")
    s.add_argument("--no-processes", action="store_true")
    s.add_argument("--no-persistence", action="store_true")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    policy(s)
    s.set_defaults(fn=cmd_scan)

    m = sub.add_parser("monitor", help="run continuous protection with the dashboard")
    m.add_argument("--port", type=int)
    m.add_argument("--no-dashboard", action="store_true")
    m.add_argument("--open", action="store_true", help="open the dashboard in your browser")
    policy(m)
    m.set_defaults(fn=cmd_monitor)

    d = sub.add_parser("dashboard", help="serve the dashboard without monitoring")
    d.add_argument("--port", type=int)
    d.add_argument("--open", action="store_true")
    policy(d)
    d.set_defaults(fn=cmd_dashboard)

    i = sub.add_parser("incidents", help="list, show, approve, dismiss or revert incidents")
    i.add_argument("verb", nargs="?", choices=["list", "show", "approve", "dismiss", "revert"])
    i.add_argument("id", nargs="?")
    i.add_argument("--all", action="store_true", help="include dismissed and reverted")
    i.add_argument("--limit", type=int, default=50)
    policy(i)
    i.set_defaults(fn=cmd_incidents)

    q = sub.add_parser("quarantine", help="list, restore or purge quarantined items")
    q.add_argument("verb", nargs="?", choices=["list", "restore", "purge"])
    q.add_argument("id", nargs="?")
    q.add_argument("--force", action="store_true", help="restore beside an existing file")
    q.add_argument("--yes", action="store_true", help="confirm permanent deletion")
    q.set_defaults(fn=cmd_quarantine)

    e = sub.add_parser("eicar", help="write the harmless EICAR test file to check detection")
    e.add_argument("path", nargs="?")
    e.set_defaults(fn=cmd_eicar)

    t = sub.add_parser("test-alert", help="send a test macOS notification")
    t.set_defaults(fn=cmd_test_alert)

    dr = sub.add_parser("doctor", help="check permissions, tools and credentials")
    dr.add_argument("--ping", action="store_true", help="also make one tiny API call")
    dr.set_defaults(fn=cmd_doctor)

    ia = sub.add_parser("install-agent", help="start the monitor automatically at login")
    ia.add_argument("--print", action="store_true", help="show the LaunchAgent plist without installing")
    ia.set_defaults(fn=cmd_install_agent)

    ua = sub.add_parser("uninstall-agent", help="stop starting the monitor at login")
    ua.set_defaults(fn=cmd_uninstall_agent)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if not args.verbose:
        logging.getLogger("httpx").setLevel(logging.WARNING)
        logging.getLogger("httpx2").setLevel(logging.WARNING)
    try:
        return args.fn(args) or 0
    except KeyboardInterrupt:
        return 130

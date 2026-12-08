"""Install LLM Antivirus's monitor as a per-user LaunchAgent so it runs at login."""

from __future__ import annotations

import os
import plistlib
import sys
from pathlib import Path

from llmantivirus.collect.fileinfo import run

LABEL = "com.cartertech.llmantivirus"
PLIST = Path.home() / "Library" / "LaunchAgents" / f"{LABEL}.plist"
LOG_DIR = Path.home() / "Library" / "Logs" / "llmantivirus"


def build_plist(python: str | None = None, config: str | None = None) -> dict:
    args = [python or sys.executable, "-m", "llmantivirus"]
    if config:
        args += ["--config", str(Path(config).expanduser().resolve())]
    args += ["monitor"]
    return {
        "Label": LABEL,
        "ProgramArguments": args,
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ProcessType": "Background",
        "ThrottleInterval": 30,
        "StandardOutPath": str(LOG_DIR / "llmantivirus.log"),
        "StandardErrorPath": str(LOG_DIR / "llmantivirus.log"),
        "EnvironmentVariables": {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin",
                                 "PYTHONUNBUFFERED": "1"},
        "WorkingDirectory": str(Path.home()),
    }


def install(config: str | None = None) -> str:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    PLIST.parent.mkdir(parents=True, exist_ok=True)
    domain = f"gui/{os.getuid()}"
    if PLIST.exists():
        run(["launchctl", "bootout", domain, str(PLIST)])
    with open(PLIST, "wb") as f:
        plistlib.dump(build_plist(config=config), f)
    r = run(["launchctl", "bootstrap", domain, str(PLIST)])
    if r is None or r.returncode != 0:
        raise RuntimeError(f"launchctl bootstrap failed: {(r.stderr if r else '').strip()}")
    return str(PLIST)


def uninstall() -> bool:
    if not PLIST.exists():
        return False
    run(["launchctl", "bootout", f"gui/{os.getuid()}", str(PLIST)])
    PLIST.unlink()
    return True


def status() -> str | None:
    r = run(["launchctl", "print", f"gui/{os.getuid()}/{LABEL}"])
    if r is None or r.returncode != 0:
        return None
    for line in r.stdout.splitlines():
        if line.strip().startswith("state ="):
            return line.split("=", 1)[1].strip()
    return "loaded"

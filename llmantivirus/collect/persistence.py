"""Places malware uses to survive a reboot: launchd jobs, cron, shell profiles."""

from __future__ import annotations

import hashlib
import os
import plistlib
import stat
from pathlib import Path

from llmantivirus.collect.fileinfo import run
from llmantivirus.safety import INLINE_FLAGS, is_interpreter, script_argument


def _script_from_args(args: list[str]) -> tuple[str | None, str | None]:
    """For an interpreter command line, return (script_path, inline_code)."""
    for i, a in enumerate(args[1:], start=1):
        if a in INLINE_FLAGS:
            return None, (args[i + 1] if a != "-" and i + 1 < len(args) else None)
    return script_argument(args), None


def read_launch_item(plist: Path) -> dict:
    item: dict = {"plist": str(plist), "name": plist.name}
    try:
        raw = plist.read_bytes()
        st = plist.stat()
    except OSError as e:
        item["error"] = str(e)
        return item
    item["plist_sha256"] = hashlib.sha256(raw).hexdigest()
    item["plist_mtime"] = st.st_mtime
    item["plist_created"] = getattr(st, "st_birthtime", st.st_ctime)
    item["plist_mode"] = oct(stat.S_IMODE(st.st_mode))
    item["world_writable"] = bool(st.st_mode & stat.S_IWOTH)
    item["domain"] = "system" if "/LaunchDaemons" in str(plist) else "gui"
    try:
        data = plistlib.loads(raw)
    except Exception as e:  # malformed plists are themselves worth a look
        item["parse_error"] = str(e)[:200]
        return item
    if not isinstance(data, dict):
        item["parse_error"] = "plist root is not a dictionary"
        return item

    args = data.get("ProgramArguments") or []
    if not isinstance(args, list):
        args = [str(args)]
    args = [str(a) for a in args]
    program = data.get("Program") or (args[0] if args else None)
    item.update(
        label=data.get("Label"),
        program=program,
        args=args[:40],
        run_at_load=bool(data.get("RunAtLoad")),
        keep_alive=bool(data.get("KeepAlive")),
        start_interval=data.get("StartInterval"),
        watch_paths=data.get("WatchPaths"),
        disabled=bool(data.get("Disabled")),
    )
    if program and is_interpreter(program):
        script, inline = _script_from_args(args or [program])
        item["script"] = script
        item["inline_code"] = inline[:4000] if inline else None
    return item


def list_launch_items(dirs: list[Path]) -> list[dict]:
    items = []
    for d in dirs:
        try:
            entries = sorted(d.iterdir())
        except OSError:
            continue
        for p in entries:
            if p.suffix == ".plist" and p.is_file():
                items.append(read_launch_item(p))
    return items


def read_crontab() -> list[str]:
    r = run(["crontab", "-l"], timeout=5)
    if r is None or r.returncode != 0:
        return []
    return [ln for ln in r.stdout.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def read_profile(path: Path) -> list[tuple[int, str]]:
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return []
    return [(i + 1, ln) for i, ln in enumerate(text.splitlines()) if ln.strip() and not ln.lstrip().startswith("#")]


SYSTEM_VOLUMES = {"Recovery", "Preboot", "VM", "Update", "xarts", "iSCPreboot", "Hardware", "Data",
                  "com.apple.TimeMachine.localsnapshots"}


def mounted_volumes() -> list[Path]:
    """User-visible mounted disks (DMGs, USB drives), excluding macOS system volumes."""
    vols = []
    try:
        for v in Path("/Volumes").iterdir():
            if v.is_symlink() or v.name in SYSTEM_VOLUMES:  # "Macintosh HD" -> /
                continue
            try:
                if os.path.ismount(v):
                    vols.append(v)
            except OSError:
                pass
    except OSError:
        pass
    return vols

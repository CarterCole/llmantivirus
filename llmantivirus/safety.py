"""Guards that keep LLM Antivirus from damaging the system it protects.

Every destructive action passes through here first.  The rules are
deliberately conservative: LLM Antivirus never touches macOS system files, never
kills core or system processes, never kills itself or the shell that launched
it, and never quarantines a whole ordinary folder.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import psutil

from llmantivirus.config import Config

HOME = Path.home()

# SIP-protected or Apple-managed locations.  Files here are never quarantined
# and processes running from here are never killed (except interpreters
# running an attacker's script, see below).
SYSTEM_PREFIXES = (
    "/System/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/libexec/",
    "/usr/lib/",
    "/usr/share/",
    "/bin/",
    "/sbin/",
    "/Library/Apple/",
    "/private/var/db/",
    "/Library/Developer/CommandLineTools/",
    "/Applications/Xcode.app/",
)

BUNDLE_SUFFIXES = (
    ".app", ".bundle", ".plugin", ".appex", ".framework", ".xpc", ".kext",
    ".saver", ".prefpane", ".mdimporter", ".qlgenerator", ".pkg", ".mpkg",
)

INTERPRETER_RE = re.compile(
    r"^(sh|bash|zsh|dash|ksh|tcsh|csh|fish|osascript|node|php|tclsh|pwsh|"
    r"python[0-9.]*|Python|perl[0-9.]*|ruby[0-9.]*)$"
)


def is_interpreter(exe_or_name: str | None) -> bool:
    return bool(exe_or_name) and bool(INTERPRETER_RE.match(os.path.basename(exe_or_name)))


def under(path: str, prefixes: tuple[str, ...]) -> bool:
    return any(path.startswith(p) for p in prefixes)


def is_system_path(path: str | None) -> bool:
    return bool(path) and under(str(path), SYSTEM_PREFIXES)


INLINE_FLAGS = {"-c", "-e", "-E", "-m", "-"}  # inline code, a module, or code from stdin


def script_argument(cmdline: list[str]) -> str | None:
    """The script file an interpreter command line runs, or None for inline/stdin code."""
    for arg in cmdline[1:]:
        if arg in INLINE_FLAGS:
            return None
        if arg.startswith("-"):
            continue
        return arg
    return None


def interpreter_payload(cmdline: list[str]) -> bool:
    """True when an interpreter runs inline code, stdin code or a non-system script."""
    if any(arg in INLINE_FLAGS for arg in cmdline[1:]):
        return True
    script = script_argument(cmdline)
    return bool(script) and not is_system_path(script)


def _resolve(p: Path) -> Path:
    try:
        return p.expanduser().resolve(strict=False)
    except (OSError, RuntimeError):
        return p.expanduser().absolute()


class Safety:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        pkg_dir = Path(__file__).resolve().parent
        self.self_paths: list[Path] = [pkg_dir, _resolve(Path(sys.prefix)), _resolve(cfg.home)]
        project = pkg_dir.parent
        pyproject = project / "pyproject.toml"
        try:
            if pyproject.exists() and 'name = "llmantivirus"' in pyproject.read_text():
                self.self_paths.append(project)  # source checkout: tests hold fake malware strings
        except OSError:
            pass
        self.self_paths.append(HOME / "Library" / "LaunchAgents" / "com.cartertech.llmantivirus.plist")
        self.allow_paths = [_resolve(p) for p in cfg.expand(cfg.allow_paths)]
        self.never_touch = {
            _resolve(Path(p))
            for p in ("/", "/Users", "/Applications", "/Library", "/tmp", "/private/tmp",
                      "/Users/Shared", "/Volumes", "/private", "/var", "/opt")
        } | {_resolve(HOME / d) for d in ("", "Library", "Downloads", "Desktop", "Documents",
                                          "Library/LaunchAgents", "Applications")}
        self._protected_pids = self._self_and_ancestors()

    # ------------------------------------------------------------------ paths
    @staticmethod
    def _within(path: Path, roots: list[Path]) -> bool:
        for root in roots:
            if path == root or root in path.parents:
                return True
        return False

    def is_self_path(self, path: str | Path) -> bool:
        return self._within(_resolve(Path(path)), self.self_paths)

    def is_allowlisted_path(self, path: str | Path) -> bool:
        return self._within(_resolve(Path(path)), self.allow_paths)

    def skip_scan(self, path: str | Path) -> bool:
        """Paths the scanner should ignore entirely."""
        return self.is_self_path(path) or self.is_allowlisted_path(path)

    def protect_path(self, path: str | Path) -> str | None:
        """Return why `path` must not be quarantined, or None if it may be."""
        raw = Path(path).expanduser()
        rp = _resolve(raw)
        if rp in self.never_touch or raw in self.never_touch:
            return "it is a top-level system or home folder"
        if is_system_path(str(rp)) or is_system_path(str(raw)):
            return "it is a protected macOS system file"
        if self.is_self_path(rp):
            return "it belongs to LLM Antivirus itself"
        if self.is_allowlisted_path(rp):
            return "it is on your allowlist"
        if raw.is_dir() and not raw.is_symlink() and not raw.name.lower().endswith(BUNDLE_SUFFIXES):
            return "it is an ordinary folder (LLM Antivirus only quarantines files and app bundles)"
        return None

    # -------------------------------------------------------------- processes
    def _self_and_ancestors(self) -> set[int]:
        pids = {0, 1, os.getpid()}
        try:
            for parent in psutil.Process(os.getpid()).parents():
                pids.add(parent.pid)
        except psutil.Error:
            pass
        return pids

    def protect_process(self, proc: psutil.Process, *, descendant: bool = False) -> str | None:
        """Return why `proc` must not be suspended or killed, or None if it may be.

        `descendant=True` is used for children of a process already judged
        malicious: those are attacker-controlled even when they run a system
        binary (e.g. /usr/bin/curl spawned by a stealer), so only the core
        rules apply.
        """
        pid = proc.pid
        if pid in self._protected_pids:
            return "it is LLM Antivirus itself, its parent shell, or a core system process"
        try:
            exe = proc.exe() or ""
        except psutil.Error:
            exe = ""
        try:
            cmdline = proc.cmdline() or []
        except psutil.Error:
            cmdline = []
        if exe and self.is_allowlisted_path(exe):
            return "its program is on your allowlist"
        if exe and _resolve(Path(exe)) == _resolve(Path(sys.executable)) and any("llmantivirus" in a for a in cmdline[1:4]):
            return "it is another LLM Antivirus process"
        if descendant:
            return None
        if exe and is_system_path(exe):
            if is_interpreter(exe) and interpreter_payload(cmdline):
                return None  # the script, not the interpreter, is the threat
            return "it is a macOS system process"
        if not exe and pid < 100:
            return "it is a low-numbered system process LLM Antivirus cannot inspect"
        return None

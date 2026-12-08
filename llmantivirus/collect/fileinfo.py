"""Static inspection of a single file or app bundle."""

from __future__ import annotations

import hashlib
import json
import math
import os
import plistlib
import re
import stat
import subprocess
from collections import Counter
from functools import lru_cache
from pathlib import Path

from llmantivirus.safety import BUNDLE_SUFFIXES

MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",  # 32/64-bit big endian
    b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",  # 32/64-bit little endian
}
FAT_MAGICS = {b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}

SCRIPT_EXTS = {
    ".sh", ".bash", ".zsh", ".command", ".tool", ".py", ".pl", ".rb", ".js", ".mjs",
    ".applescript", ".scpt", ".php", ".ps1", ".terminal", ".lua", ".tcl", ".swift",
}
TEXT_EXTS = {".plist", ".xml", ".json", ".txt", ".cfg", ".conf", ".ini", ".yaml", ".yml"}
EXEC_EXTS = {".dylib", ".so", ".bundle", ".o"}


def run(cmd: list[str], timeout: float = 10.0) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def sha256_file(path: Path, limit: int = 1024 * 1024 * 1024) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            read = 0
            while chunk := f.read(1024 * 1024):
                h.update(chunk)
                read += len(chunk)
                if read > limit:
                    return None
    except OSError:
        return None
    return h.hexdigest()


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def detect_type(head: bytes, path: Path) -> str:
    magic = head[:4]
    if magic in MACHO_MAGICS:
        return "macho"
    if magic in FAT_MAGICS:
        # 0xcafebabe is also a Java class file; fat Mach-O has a small arch count next.
        if len(head) >= 8 and int.from_bytes(head[4:8], "big") < 40:
            return "macho"
        return "java_class"
    if head.startswith(b"#!"):
        return "script"
    if head.startswith(b"FasdUAS"):
        return "applescript_compiled"
    if head.startswith(b"bplist00") or (b"<plist" in head[:300] and head.lstrip().startswith(b"<?xml")):
        return "plist"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if head.startswith(b"xar!"):
        return "pkg"
    if head.startswith(b"%PDF"):
        return "pdf"
    ext = path.suffix.lower()
    if ext == ".dmg":
        return "dmg"
    if ext in SCRIPT_EXTS:
        return "script"
    if b"\x00" not in head[:2048]:
        return "text"
    return "data"


def quarantine_attr(path: Path) -> str | None:
    r = run(["xattr", "-p", "com.apple.quarantine", str(path)], timeout=5)
    if r and r.returncode == 0:
        return r.stdout.strip()
    return None


@lru_cache(maxsize=4096)
def _codesign(path: str, _mtime_ns: int, _size: int) -> dict:
    r = run(["codesign", "-dv", "--verbose=2", path], timeout=15)
    if r is None:
        return {"status": "error"}
    out = r.stderr
    if "not signed at all" in out:
        return {"status": "unsigned"}
    if r.returncode != 0:
        return {"status": "error", "detail": out.strip()[:200]}
    authorities = re.findall(r"^Authority=(.+)$", out, re.M)
    team = re.search(r"^TeamIdentifier=(.+)$", out, re.M)
    ident = re.search(r"^Identifier=(.+)$", out, re.M)
    if "Signature=adhoc" in out:
        status = "adhoc"
    elif authorities and authorities[0].endswith("Software Signing") and "Apple Root CA" in authorities:
        status = "apple"  # "Software Signing" / "macOS Software Signing"
    elif authorities and authorities[0].startswith("Apple Mac OS Application Signing"):
        status = "app_store"
    elif authorities and authorities[0].startswith("Developer ID Application"):
        status = "developer_id"
    elif authorities:
        status = "other"
    else:
        status = "adhoc"
    team_id = team.group(1).strip() if team else None
    if team_id == "not set":
        team_id = None
    result = {
        "status": status,
        "authority": authorities[:3],
        "team_id": team_id,
        "identifier": ident.group(1).strip() if ident else None,
    }
    if status not in ("apple",):
        v = run(["codesign", "--verify", "--strict", path], timeout=30)
        if v is not None:
            result["valid"] = v.returncode == 0
            if v.returncode != 0:
                result["verify_error"] = v.stderr.strip()[:200]
    return result


def code_signature(path: str | Path) -> dict:
    try:
        st = os.stat(path)
    except OSError:
        return {"status": "missing"}
    return dict(_codesign(str(path), st.st_mtime_ns, st.st_size))


@lru_cache(maxsize=1024)
def _gatekeeper(path: str, _mtime_ns: int) -> dict:
    r = run(["spctl", "--assess", "-vv", "--type", "execute", path], timeout=30)
    if r is None:
        return {}
    out = (r.stderr + r.stdout).strip()
    source = re.search(r"source=(.+)", out)
    return {"accepted": r.returncode == 0, "source": source.group(1).strip() if source else out[:120]}


def gatekeeper(path: str | Path) -> dict:
    try:
        return dict(_gatekeeper(str(path), os.stat(path).st_mtime_ns))
    except OSError:
        return {}


_STRING_RE = re.compile(rb"[\x20-\x7e]{6,}")
_INTERESTING_RE = re.compile(r"://|/|\.(sh|py|plist|dylib|app)\b| -[a-zA-Z]|%s|\b(curl|bash|osascript|security|launchctl|password|keychain|wallet)\b", re.I)


def binary_strings(data: bytes, limit_chars: int) -> list[str]:
    """Printable strings likely to say something about behaviour (URLs, paths, commands)."""
    seen: set[str] = set()
    out: list[str] = []
    total = 0
    for m in _STRING_RE.finditer(data):
        s = m.group().decode("ascii", "replace").strip()
        if s in seen or not _INTERESTING_RE.search(s):
            continue
        seen.add(s)
        out.append(s[:300])
        total += len(s)
        if total >= limit_chars:
            break
    return out


def bundle_main_executable(bundle: Path) -> tuple[Path | None, dict]:
    info_plist = bundle / "Contents" / "Info.plist"
    meta: dict = {}
    try:
        with open(info_plist, "rb") as f:
            data = plistlib.load(f)
        meta = {k: data.get(k) for k in ("CFBundleIdentifier", "CFBundleExecutable", "CFBundleName",
                                          "CFBundleShortVersionString", "LSUIElement", "LSBackgroundOnly")
                if data.get(k) is not None}
        exe_name = data.get("CFBundleExecutable")
        if exe_name:
            exe = bundle / "Contents" / "MacOS" / exe_name
            if exe.exists():
                return exe, meta
    except (OSError, plistlib.InvalidFileException, ValueError):
        pass
    macos = bundle / "Contents" / "MacOS"
    try:
        candidates = sorted(p for p in macos.iterdir() if p.is_file())
        return (candidates[0] if candidates else None), meta
    except OSError:
        return None, meta


def plist_as_text(data: bytes) -> str | None:
    try:
        obj = plistlib.loads(data)
    except Exception:
        return None
    return json.dumps(obj, indent=1, default=str)[:200_000]


def inspect_file(path: str | Path, max_bytes: int = 24_000, deep: bool = True) -> dict:
    """Collect static facts about a file or bundle.

    `deep` adds code-signature verification, Gatekeeper assessment and
    AppleScript decompilation, which cost a subprocess each.
    """
    p = Path(path)
    info: dict = {"path": str(p), "name": p.name, "exists": False}
    try:
        st = p.lstat()
    except OSError:
        return info
    info["exists"] = True
    info.update(
        size=st.st_size,
        mode=oct(stat.S_IMODE(st.st_mode)),
        uid=st.st_uid,
        mtime=st.st_mtime,
        created=getattr(st, "st_birthtime", st.st_ctime),
        executable=bool(st.st_mode & 0o111),
        hidden=p.name.startswith("."),
    )
    if stat.S_ISLNK(st.st_mode):
        info["kind"] = "symlink"
        try:
            info["symlink_to"] = os.readlink(p)
        except OSError:
            pass
        return info

    if stat.S_ISDIR(st.st_mode):
        if not p.name.lower().endswith(BUNDLE_SUFFIXES):
            info["kind"] = "directory"
            return info
        info["kind"] = "bundle"
        exe, meta = bundle_main_executable(p)
        info["bundle"] = meta
        if exe is not None:
            inner = inspect_file(exe, max_bytes, deep=False)
            info["main_executable"] = str(exe)
            for k in ("sha256", "file_type", "text", "strings", "entropy", "scriptish"):
                if k in inner:
                    info[k] = inner[k]
        info["signature"] = code_signature(p)
        info["quarantine_xattr"] = quarantine_attr(p)
        if deep:
            info["gatekeeper"] = gatekeeper(p)
        return info

    if not stat.S_ISREG(st.st_mode):
        info["kind"] = "special"
        return info

    info["kind"] = "file"
    try:
        with open(p, "rb") as f:
            head = f.read(4 * 1024 * 1024)
    except OSError as e:
        info["error"] = str(e)
        return info

    ftype = detect_type(head[:4096], p)
    info["file_type"] = ftype
    info["sha256"] = sha256_file(p) if st.st_size > len(head) else hashlib.sha256(head).hexdigest()
    info["entropy"] = round(shannon_entropy(head[:256 * 1024]), 3)
    info["head"] = head[:512]  # bytes; used for signature checks, stripped before storage
    scriptish = st.st_size > 0 and (ftype in ("script", "plist", "applescript_compiled") or (
        ftype == "text" and (info["executable"] or p.suffix.lower() in SCRIPT_EXTS)
    ))
    info["scriptish"] = scriptish

    if ftype == "macho":
        info["strings"] = binary_strings(head, max_bytes)
        info["signature"] = code_signature(p)
    elif ftype == "plist":
        info["text"] = (plist_as_text(head) or head[:max_bytes].decode("utf-8", "replace"))[:max_bytes]
    elif ftype == "applescript_compiled":
        r = run(["osadecompile", str(p)], timeout=15) if deep else None
        if r and r.returncode == 0:
            info["text"] = r.stdout[:max_bytes]
        else:
            info["strings"] = binary_strings(head, max_bytes)
    elif ftype in ("script", "text"):
        info["text"] = head[:max_bytes].decode("utf-8", "replace")
        if len(head) > max_bytes:
            info["text_truncated"] = True

    if ftype in ("macho", "script", "applescript_compiled", "pkg", "zip", "dmg") or info["executable"]:
        info["quarantine_xattr"] = quarantine_attr(p)
    if deep and ftype == "macho":
        info["gatekeeper"] = gatekeeper(p)
    return info


def public_view(info: dict) -> dict:
    """The JSON-safe part of an inspect_file() result."""
    return {k: v for k, v in info.items() if k != "head"}

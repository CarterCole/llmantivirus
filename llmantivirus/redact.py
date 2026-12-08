"""Strip secrets and identifying details from evidence before it leaves the Mac."""

from __future__ import annotations

import getpass
import json
import re
from pathlib import Path

_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED PRIVATE KEY]"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"), "[REDACTED ANTHROPIC KEY]"),
    (re.compile(r"\bsk-(proj-)?[A-Za-z0-9_\-]{20,}"), "[REDACTED API KEY]"),
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED AWS KEY ID]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "[REDACTED GITHUB TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"), "[REDACTED GITHUB TOKEN]"),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}"), "[REDACTED SLACK TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}"), "[REDACTED GOOGLE KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"), "[REDACTED JWT]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/\-]{16,}=*"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)(://[^/\s:@]+):[^/\s@]+@"), r"\1:[REDACTED]@"),
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth)(\s*[=:]\s*|\s+)(['\"]?)[^\s'\"&;,]{6,}\3"),
     r"\1\2\3[REDACTED]\3"),
]


def _home_patterns() -> list[tuple[re.Pattern, str]]:
    pats = []
    home = str(Path.home())
    if home not in ("/", "/var/root"):
        pats.append((re.compile(re.escape(home) + r"(?=/|\b)"), "~"))
    try:
        user = getpass.getuser()
    except Exception:
        user = ""
    if user and len(user) >= 3 and user not in ("root", "admin", "user"):
        pats.append((re.compile(r"/Users/" + re.escape(user) + r"\b"), "~"))
        pats.append((re.compile(r"\b" + re.escape(user) + r"\b"), "<user>"))
    return pats


def redact_text(text: str) -> str:
    for pat, repl in _PATTERNS:
        text = pat.sub(repl, text)
    for pat, repl in _home_patterns():
        text = pat.sub(repl, text)
    return text


def redact_obj(obj):
    """Redact every string (keys included) inside a JSON-like structure."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        return {redact_text(str(k)): redact_obj(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj
    return redact_text(json.dumps(obj, default=str))

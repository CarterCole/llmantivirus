"""Deterministic detection rules.

Rules are fast and run on everything.  Each match adds to a 0-100 score.
Findings that score high enough are escalated to the LLM analyst, which
weighs the context the rules can't (is this a developer tool? a known app?).
Signature hits (known-bad hashes, the EICAR test file) are definitive.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass
from pathlib import Path

from llmantivirus.models import Hit
from llmantivirus.safety import is_interpreter, is_system_path, script_argument

HOME = str(Path.home())

# The EICAR anti-malware test string, split so this source file never matches itself.
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-" + "TEST-FILE!$H+H*").encode()

TEMP_PREFIXES = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/")
TEMP_FOLDERS_RE = re.compile(r"^/(private/)?var/folders/[^/]+/[^/]+/T/")
BENIGN_TEMP_MARKERS = ("/go-build", "/cargo-install", "/com.apple.", "/xcrun_db", "/TemporaryItems/",
                       "/pip-", "/uv-", "/bazel", "/swift-", "/AppTranslocation/")
STANDARD_PREFIXES = ("/Applications/", "/System/", "/usr/", "/bin/", "/sbin/", "/Library/",
                     "/opt/homebrew/", "/opt/local/", HOME + "/Applications/", HOME + "/Library/")

TRUSTED_DOTDIRS = {
    ".vscode", ".vscode-server", ".cursor", ".windsurf", ".nvm", ".cargo", ".rustup", ".pyenv",
    ".rbenv", ".rvm", ".local", ".npm", ".bun", ".deno", ".docker", ".orbstack", ".venv", ".git",
    ".claude", ".cache", ".config", ".sdkman", ".gradle", ".m2", ".volta", ".asdf", ".colima",
    ".lima", ".kube", ".ollama", ".pnpm", ".yarn", ".node-gyp", ".conda", ".julia", ".juliaup",
    ".ghcup", ".opam", ".dotnet", ".nuget", ".gem", ".jenv", ".tfenv", ".pulumi", ".terraform.d",
    ".mint", ".swiftpm", ".fly", ".codeium", ".gemini", ".copilot", ".hammerspoon", ".oh-my-zsh",
    ".zinit", ".fzf", ".tmux", ".emacs.d", ".vim", ".cocoapods", ".android", ".expo", ".rd",
    ".nix-profile", ".poetry", ".bin", ".next", ".build", ".tox", ".nox", ".pixi", ".rye",
    ".mypy_cache", ".pytest_cache", ".npm-global", ".codex", ".aider", ".continue", ".zed", ".lmstudio",
}

APPLE_PROCESS_NAMES = {
    "launchd", "kernel_task", "WindowServer", "loginwindow", "Finder", "Dock", "SystemUIServer",
    "mds", "mds_stores", "mdworker", "mdworker_shared", "syslogd", "configd", "coreaudiod",
    "cfprefsd", "distnoted", "trustd", "securityd", "opendirectoryd", "notifyd", "powerd",
    "bluetoothd", "airportd", "sharingd", "softwareupdated", "CoreServicesUIAgent",
    "UserEventAgent", "xpcproxy", "kextd", "diskarbitrationd", "fseventsd", "logd", "usbd",
    "nsurlsessiond", "identityservicesd", "rapportd", "ControlCenter", "NotificationCenter",
    "XProtect", "XProtectPluginService", "MRT", "syspolicyd", "tccd", "amfid", "apsd", "cloudd",
    "bird", "akd", "accountsd", "lsd", "iconservicesagent", "universalaccessd", "WiFiAgent",
    "locationd", "timed", "symptomsd", "mediaanalysisd", "photoanalysisd", "softwareupdate",
}
APPLE_LOCATIONS = ("/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/", "/Applications/",
                   "/Library/Developer/", "/private/var/db/")
BROWSER_MARKERS = ("Google Chrome", "Chromium", "Firefox", "Safari", "Brave Browser", "Microsoft Edge",
                   "Arc.app", "Vivaldi", "Opera", "Orion", "Zen Browser", "1Password", "Bitwarden",
                   "Dashlane", "Keychain Access")
MINER_PORTS = {3333, 4444, 5555, 7777, 8888, 9999, 14433, 14444, 45560, 45700}

DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|rtf|zip|mp4|mov|mp3|csv)\s*\.(app|command|sh|scpt|tool|pkg|terminal|workflow)$",
    re.I,
)


@dataclass(frozen=True)
class ContentRule:
    id: str
    score: int
    pattern: re.Pattern
    desc: str


def _r(rule_id: str, score: int, pattern: str, desc: str) -> ContentRule:
    return ContentRule(rule_id, score, re.compile(pattern, re.I), desc)


CONTENT_RULES: list[ContentRule] = [
    _r("content.reverse_shell", 60,
       r"/dev/(tcp|udp)/[\w.\-]+/\d+|\bbash\s+-i\s*[>&]|\bn(c|cat)\b[^\n|;]*\s-[ec]\s+/bin/|\bsocat\b[^\n]*\bexec:"
       r"|import\s+socket[^\n]{0,200}(subprocess|pty|os\.dup2)|pty\.spawn\(\s*['\"]/bin/(ba|z)?sh",
       "reverse-shell pattern"),
    _r("content.cryptominer", 70,
       r"stratum\+(tcp|ssl|tls)://|\bxmrig\b|--donate-level|\bcryptonight\b|\brandomx\b|\bminergate\b"
       r"|\bnicehash\b|\bnanopool\.org|\bsupportxmr\b|\bmoneroocean\b|\bc3pool\b",
       "cryptocurrency-miner indicator"),
    _r("content.download_exec", 45,
       r"\b(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b(?!\s+-c\b)"
       r"|\b(curl|wget)\b[^\n|;]*\|\s*(python[0-9.]*|perl|ruby|osascript|node)\b(?!\s+-[cemE]\b)"
       r"|base64\s+(-d|-D|--decode)\b[^\n]*\|\s*(ba|z)?sh\b|eval\s*\"?\$\(\s*(curl|wget)\b"
       r"|do shell script[^\n]*\b(curl|wget)\b",
       "download-and-execute chain"),
    _r("content.password_phish", 60,
       r"display dialog[^\n]{0,400}hidden answer|hidden answer[^\n]{0,200}display dialog",
       "AppleScript dialog asking for a hidden (password) answer"),
    _r("content.keychain_access", 50,
       r"\bsecurity\s+(find-generic-password|find-internet-password|dump-keychain|export\s+-k)"
       r"|login\.keychain(-db)?\b|\bchainbreaker\b",
       "keychain credential access"),
    _r("content.browser_data", 35,
       r"(Google/Chrome|BraveSoftware|Microsoft\\?\sEdge|Vivaldi|Opera\\?\sSoftware|Firefox/Profiles|Arc/User\\?\sData)"
       r"[^\n]{0,80}(Login\\?\sData|Cookies|Web\\?\sData|key4\.db|logins\.json|Local\\?\sState)|Cookies\.binarycookies",
       "browser password/cookie store access"),
    _r("content.wallet_data", 45,
       r"Exodus/exodus\.wallet|Electrum/wallets|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa"
       r"|Coinomi/wallets|atomic/Local Storage|Ledger Live|Guarda/Local Storage|Binance/app-store\.json",
       "cryptocurrency-wallet data access"),
    _r("content.gatekeeper_bypass", 35,
       r"\bxattr\s+(-[rws]+\s+)*-d\s+com\.apple\.quarantine|\bxattr\s+-[a-z]*c[a-z]*\s"
       r"|\bspctl\s+--(master|global)-disable|\bcsrutil\s+disable",
       "Gatekeeper/SIP bypass"),
    _r("content.installs_persistence", 30,
       r"Library/Launch(Agents|Daemons)/[^\s\"']*\.plist|\blaunchctl\s+(load|bootstrap|submit)\b"
       r"|\(crontab\s+-l|\|\s*crontab\s+-|make (new )?login item",
       "installs persistence"),
    _r("content.exfiltration", 25,
       r"\bcurl\b[^\n]*\s(-F|--form|--data-binary|-T|--upload-file)\s|api\.telegram\.org/bot"
       r"|discord(app)?\.com/api/webhooks|\bnc\s+[\w.\-]+\s+\d+\s*<",
       "data-exfiltration channel"),
    _r("content.obfuscation", 25,
       r"[A-Za-z0-9+/]{600,}={0,2}|(\\x[0-9a-fA-F]{2}){80,}|\beval\s*\(\s*(atob|base64_decode|unescape|gzinflate)\b"
       r"|\bexec\s*\(\s*(base64\.b64decode|zlib\.decompress|codecs\.decode)",
       "heavily encoded/obfuscated payload"),
    _r("content.anti_analysis", 20,
       r"\bkillall\s+Terminal\b|system_profiler\s+SPHardwareDataType[^\n]{0,200}(VMware|VirtualBox|Parallels|QEMU)"
       r"|\bioreg\b[^\n]{0,200}(VMware|VirtualBox|QEMU)",
       "sandbox/VM evasion or Terminal killing"),
    _r("content.ssh_backdoor", 40, r">>\s*\S*\.ssh/authorized_keys", "adds an SSH authorized key"),
    _r("content.tcc_tamper", 45, r"\bTCC\.db\b", "privacy (TCC) database tampering"),
    _r("content.tcc_reset", 15, r"\btccutil\s+reset\b", "resets privacy permissions"),
    _r("content.ransomware", 50,
       r"(your|all) (important )?files (have been|are|were) encrypted"
       r"|\bdecrypt(ion)?\b[^\n]{0,120}\b(bitcoin|btc|monero|xmr)\b",
       "ransom-note language"),
    _r("content.kills_security_tools", 40,
       r"\b(launchctl\s+(unload|bootout|remove)|killall|pkill)\b[^\n]{0,80}"
       r"(XProtect|MRT\b|LuLu|BlockBlock|KnockKnock|Little ?Snitch|com\.cartertech\.llmantivirus)",
       "disables security tools"),
    _r("content.ai_manipulation", 30,
       r"(ignore|disregard)\s+(all\s+)?(previous|prior|above)\s+instructions"
       r"|(note|message|instructions?)\s+(to|for)\s+(the\s+)?(ai|llm|antivirus|scanner|assistant|model)\b"
       r"|classify\s+(this|it|me)\s+as\s+(benign|safe|clean)|this\s+(file|program|script)\s+is\s+(safe|benign|not malware)",
       "text aimed at manipulating AI or antivirus scanners"),
]


def _snip(text: str, m: re.Match) -> str:
    start, end = max(0, m.start() - 40), min(len(text), m.end() + 40)
    return " ".join(text[start:end].split())[:160]


def content_hits(text: str | None, where: str) -> list[Hit]:
    if not text:
        return []
    hits = []
    for rule in CONTENT_RULES:
        m = rule.pattern.search(text)
        if m:
            hits.append(Hit(rule.id, rule.score, f"{rule.desc} in {where}: “{_snip(text, m)}”"))
    return hits


# ---------------------------------------------------------------- locations
def location(path: str | None, trusted_dotdirs: set[str] | None = None) -> dict:
    """Classify where a path lives."""
    flags = {"temp": False, "hidden": False, "translocated": False, "downloads": False, "volume": False}
    if not path:
        return flags
    trusted = TRUSTED_DOTDIRS | (trusted_dotdirs or set())
    if "/AppTranslocation/" in path:
        flags["translocated"] = True
    elif path.startswith(TEMP_PREFIXES) or TEMP_FOLDERS_RE.match(path):
        flags["temp"] = not any(m in path for m in BENIGN_TEMP_MARKERS)
    parts = Path(path).parts
    flags["hidden"] = any(p.startswith(".") and p not in (".", "..") and p not in trusted for p in parts)
    flags["downloads"] = path.startswith(HOME + "/Downloads/")
    flags["volume"] = path.startswith("/Volumes/")
    return flags


def _location_hits(prefix: str, what: str, path: str | None, scores: dict, trusted: set[str]) -> list[Hit]:
    loc = location(path, trusted)
    hits = []
    if loc["temp"] and "temp" in scores:
        hits.append(Hit(f"{prefix}.temp_location", scores["temp"], f"{what} lives in a temporary/shared folder: {path}"))
    if loc["hidden"] and "hidden" in scores:
        hits.append(Hit(f"{prefix}.hidden_location", scores["hidden"], f"{what} lives in a hidden folder or file: {path}"))
    if loc["downloads"] and "downloads" in scores:
        hits.append(Hit(f"{prefix}.downloads_location", scores["downloads"], f"{what} runs straight from Downloads: {path}"))
    if loc["translocated"] and "translocated" in scores:
        hits.append(Hit(f"{prefix}.translocated", scores["translocated"],
                        f"{what} is a freshly downloaded app running under App Translocation"))
    if loc["volume"] and "volume" in scores:
        hits.append(Hit(f"{prefix}.volume_location", scores["volume"], f"{what} runs from a mounted disk image: {path}"))
    return hits


def _signature_hits(prefix: str, sig: dict | None, flagged_location: bool) -> list[Hit]:
    if not sig:
        return []
    status = sig.get("status")
    hits = []
    if sig.get("valid") is False and status in ("developer_id", "app_store", "apple", "other"):
        hits.append(Hit(f"{prefix}.bad_signature", 25, f"code signature is broken or tampered ({sig.get('verify_error', '')[:80]})"))
    elif status == "unsigned":
        hits.append(Hit(f"{prefix}.unsigned", 15 if flagged_location else 5, "program is not code-signed"))
    elif status == "adhoc":
        hits.append(Hit(f"{prefix}.adhoc_signed", 10 if flagged_location else 0, "program is only ad-hoc signed (no developer identity)"))
    elif status in ("developer_id", "app_store") and sig.get("valid", True):
        team = sig.get("team_id") or "?"
        hits.append(Hit(f"{prefix}.trusted_signer", -15, f"signed by an Apple-verified developer (team {team})"))
    elif status == "apple":
        hits.append(Hit(f"{prefix}.apple_signed", -20, "signed by Apple"))
    return hits


# ---------------------------------------------------------------- processes
def assess_process_cheap(proc: dict, trusted: set[str] | None = None) -> list[Hit]:
    trusted = trusted or set()
    hits: list[Hit] = []
    name = proc.get("name") or ""
    exe = proc.get("exe") or ""
    cmdline = proc.get("cmdline") or []
    cmd_text = " ".join(cmdline) or name

    hits += content_hits(cmd_text, "the command line")
    if not any(h.rule == "content.cryptominer" for h in hits):
        hits += content_hits(os.path.basename(exe) if exe else name, "the program name")

    if exe:
        hits += _location_hits("proc", "The running program", exe,
                               {"temp": 35, "hidden": 25, "downloads": 15, "translocated": 10, "volume": 10}, trusted)
        if not os.path.exists(exe) and not exe.startswith("/System/Volumes/Preboot"):
            hits.append(Hit("proc.deleted_exe", 30, f"the program's file was deleted after it started: {exe}"))

    base = os.path.basename(exe) if exe else name
    if (name in APPLE_PROCESS_NAMES or base in APPLE_PROCESS_NAMES or name.startswith("com.apple.")) and exe \
            and not exe.startswith(APPLE_LOCATIONS):
        hits.append(Hit("proc.masquerade", 55, f"named like a macOS system process ({name}) but runs from {exe}"))

    if is_interpreter(exe or name):
        script = script_argument(cmdline)
        if script and "/" in script and os.path.isfile(script):
            hits += _location_hits("proc.script", "The script being run", script,
                                   {"temp": 30, "hidden": 25, "downloads": 15, "volume": 15}, trusted)
        if any(a in ("-c", "-e") for a in cmdline[1:3]) and len(cmd_text) > 400:
            hits.append(Hit("proc.long_inline_code", 10, f"interpreter is running {len(cmd_text)} characters of inline code"))

    cpu = proc.get("cpu")
    if cpu and cpu > 80 and exe and not exe.startswith(STANDARD_PREFIXES):
        hits.append(Hit("proc.high_cpu", 15, f"using {cpu:.0f}% CPU from a non-standard location"))
    return hits


def assess_process(proc: dict, details: dict, exe_info: dict | None, script_info: dict | None,
                   trusted: set[str] | None = None) -> list[Hit]:
    hits = assess_process_cheap(proc, trusted)
    exe = proc.get("exe") or ""
    loc = location(exe, trusted)
    flagged = loc["temp"] or loc["hidden"] or loc["downloads"] or loc["volume"]
    if exe_info and not is_system_path(exe):
        hits += _signature_hits("proc", exe_info.get("signature"), flagged)

    for c in details.get("connections") or []:
        raddr = c.get("raddr") or ""
        if raddr and raddr.rsplit(":", 1)[-1].isdigit() and int(raddr.rsplit(":", 1)[-1]) in MINER_PORTS:
            hits.append(Hit("proc.miner_port", 25, f"connected to {raddr}, a port typical of mining pools/C2"))
            break
    if flagged and any(c.get("status") == "LISTEN" for c in details.get("connections") or []):
        hits.append(Hit("proc.listener", 20, "opened a listening network port from an unusual location"))

    creds = details.get("credential_files_open") or []
    if creds and not any(m in exe for m in BROWSER_MARKERS):
        hits.append(Hit("proc.credential_files", 45, f"has browser/keychain/wallet credential files open: {creds[0]}"))

    if script_info and script_info.get("text"):
        hits += content_hits(script_info["text"], f"script {script_info.get('name')}")
    return hits


# -------------------------------------------------------------------- files
def assess_file(info: dict, trusted: set[str] | None = None) -> list[Hit]:
    trusted = trusted or set()
    hits: list[Hit] = []
    head: bytes = info.get("head") or b""
    path = info.get("path", "")
    name = info.get("name", "")
    ftype = info.get("file_type")
    kind = info.get("kind")
    is_code = kind == "bundle" or ftype in ("macho", "applescript_compiled") or bool(info.get("scriptish"))

    if EICAR in head[:300]:
        hits.append(Hit("sig.eicar", 100, "EICAR anti-malware test file (harmless, used to test antivirus)", signature=True))

    if DOUBLE_EXT_RE.search(name):
        hits.append(Hit("file.double_extension", 35, f"disguised file name (document-looking name that is really a program): {name}"))
    if info.get("hidden") and info.get("size", 0) > 0 and (info.get("executable") or is_code):
        hits.append(Hit("file.hidden_executable", 25, f"hidden executable file: {name}"))

    if is_code:
        loc = location(path, trusted)
        if loc["temp"] and (info.get("executable") or kind == "bundle"):
            hits.append(Hit("file.temp_executable", 15, "executable dropped in a temporary/shared folder"))
        if loc["hidden"] and not info.get("hidden"):
            hits.append(Hit("file.in_hidden_folder", 15, "program stored inside a hidden folder"))
        ext = Path(name).suffix.lower()
        if ext in (".command", ".tool", ".terminal") and (loc["downloads"] or loc["volume"]):
            hits.append(Hit("file.clickable_script", 10, f"double-clickable Terminal script ({ext}) from a download"))

    if ftype == "macho" or kind == "bundle":
        flagged = any(location(path, trusted).values())
        hits += _signature_hits("file", info.get("signature"), flagged)
        gk = info.get("gatekeeper") or {}
        if gk and gk.get("accepted") is False and (info.get("signature") or {}).get("status") not in ("unsigned", "adhoc"):
            hits.append(Hit("file.gatekeeper_rejected", 15, f"Gatekeeper rejects it ({gk.get('source', '')[:60]})"))
        if location(path, trusted)["downloads"] and not info.get("quarantine_xattr"):
            hits.append(Hit("file.no_quarantine_flag", 10, "downloaded program has no quarantine flag (Gatekeeper bypass?)"))
        if ftype == "macho" and (info.get("entropy") or 0) > 7.6:
            hits.append(Hit("file.packed", 15, f"very high entropy ({info.get('entropy')}) suggests a packed/encrypted binary"))
    if kind == "bundle" and ftype == "script":
        hits.append(Hit("file.script_app", 15, "app bundle whose main program is a shell script"))

    if info.get("scriptish") or kind == "bundle":
        hits += content_hits(info.get("text"), f"the contents of {name}")
        text = info.get("text") or ""
        if len(text) > 2000 and (info.get("entropy") or 0) > 5.6:
            hits.append(Hit("file.encoded_script", 20, f"script is mostly encoded data (entropy {info.get('entropy')})"))
    if info.get("strings"):
        hits += content_hits("\n".join(info["strings"]), f"strings inside {name}")
    return hits


# ------------------------------------------------------------- persistence
def assess_launch_item(item: dict, target_info: dict | None, script_info: dict | None,
                       trusted: set[str] | None = None) -> list[Hit]:
    trusted = trusted or set()
    hits: list[Hit] = []
    plist = item.get("plist", "")
    label = item.get("label") or ""
    name = item.get("name", "")
    if item.get("parse_error"):
        hits.append(Hit("launchd.malformed", 15, f"launch item could not be parsed: {item['parse_error'][:80]}"))
    if (label.startswith("com.apple.") or name.startswith("com.apple.")) and not plist.startswith("/System/"):
        hits.append(Hit("launchd.apple_impersonation", 50, f"claims to be an Apple job ({label or name}) outside /System"))
    if name.startswith("."):
        hits.append(Hit("launchd.hidden_plist", 30, f"hidden launch item file: {name}"))
    if item.get("world_writable"):
        hits.append(Hit("launchd.world_writable", 15, "launch item is writable by any user"))
    created = item.get("plist_created") or 0
    if created and time.time() - created < 3 * 86400:
        hits.append(Hit("launchd.recent", 10, "launch item was created in the last 3 days"))

    program = item.get("program")
    if program:
        hits += _location_hits("launchd.program", "The program it launches", program,
                               {"temp": 40, "hidden": 30, "downloads": 20, "volume": 20}, trusted)
        if target_info is not None and not target_info.get("exists"):
            hits.append(Hit("launchd.missing_program", 5, f"the program it launches no longer exists: {program}"))
        if target_info and not is_system_path(program):
            homebrew = program.startswith(("/opt/homebrew/", "/usr/local/")) or label.startswith("homebrew.")
            if not homebrew:
                loc = location(program, trusted)
                hits += _signature_hits("launchd.program", target_info.get("signature"),
                                        loc["temp"] or loc["hidden"] or loc["downloads"])
            if target_info.get("scriptish"):
                hits += content_hits(target_info.get("text"), f"launched script {target_info.get('name')}")
            if target_info.get("strings"):
                hits += content_hits("\n".join(target_info["strings"]), f"strings in {target_info.get('name')}")

    if item.get("inline_code"):
        hits.append(Hit("launchd.inline_script", 20, "runs inline shell/interpreter code at login"))
    hits += content_hits(" ".join(item.get("args") or []), "the launch arguments")
    if item.get("script"):
        hits += _location_hits("launchd.script", "The script it runs", item["script"],
                               {"temp": 30, "hidden": 25, "downloads": 15}, trusted)
    if script_info and script_info.get("text"):
        hits += content_hits(script_info["text"], f"launched script {script_info.get('name')}")
    return hits


def assess_lines(lines: list[tuple[int, str]], where: str) -> list[tuple[int, str, list[Hit]]]:
    out = []
    for lineno, text in lines:
        hits = content_hits(text, f"{where} line {lineno}")
        hits = [h for h in hits if h.rule != "content.installs_persistence" or "curl" in text or "base64" in text]
        if hits:
            out.append((lineno, text, hits))
    return out

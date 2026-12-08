"""Turns collector output into scored Findings with actionable artifacts."""

from __future__ import annotations

import hashlib
import os
import re
import time
from pathlib import Path

from llmantivirus.collect.fileinfo import inspect_file, public_view
from llmantivirus.collect.persistence import read_crontab, read_profile
from llmantivirus.collect.processes import process_details, processes_running
from llmantivirus.config import Config
from llmantivirus.heuristics import (assess_file, assess_launch_item, assess_lines, assess_process,
                              assess_process_cheap)
from llmantivirus.models import Artifact, Finding, Hit
from llmantivirus.safety import Safety, is_interpreter, is_system_path, script_argument

SIGNATURE_DIR = Path(__file__).parent / "signatures"
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def _h(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:12]


def load_hash_list(path: Path) -> set[str]:
    hashes: set[str] = set()
    try:
        for line in path.read_text().splitlines():
            token = line.split("#", 1)[0].strip().split()[:1]
            if token and _HEX64.match(token[0]):
                hashes.add(token[0].lower())
    except OSError:
        pass
    return hashes


def _strip_text(info: dict | None) -> dict | None:
    if info is None:
        return None
    v = public_view(info)
    v.pop("text", None)
    v.pop("strings", None)
    return v


class Detector:
    def __init__(self, cfg: Config, safety: Safety, store=None):
        self.cfg = cfg
        self.safety = safety
        self.store = store
        self.trusted = set(cfg.trusted_dotdirs)
        self.blocklist = load_hash_list(SIGNATURE_DIR / "sha256.txt") | load_hash_list(cfg.blocklist_path)
        self.allow_hashes = {h.lower() for h in cfg.allow_hashes}

    # ---------------------------------------------------------------- utils
    def hash_status(self, sha: str | None) -> str | None:
        if not sha:
            return None
        sha = sha.lower()
        if sha in self.allow_hashes:
            return "allow"
        if self.store is not None:
            listed = self.store.hash_list(sha)
            if listed:
                return listed
        if sha in self.blocklist:
            return "block"
        return None

    def _signature_gate(self, hits: list[Hit], infos: list[dict | None]) -> bool:
        """Apply hash and team allowlists/blocklists. Returns False to drop the finding."""
        for info in infos:
            if not info:
                continue
            status = self.hash_status(info.get("sha256"))
            if status == "allow":
                return False
            if status == "block":
                hits.append(Hit("sig.blocklist", 100,
                                f"{info.get('name')} matches a file already confirmed malicious", signature=True))
            team = (info.get("signature") or {}).get("team_id")
            if team and team in self.cfg.allow_team_ids:
                return False
        return True

    # ---------------------------------------------------------------- files
    def check_file(self, path: str | Path, deep: bool = True) -> Finding | None:
        p = Path(path)
        if self.safety.skip_scan(p):
            return None
        info = inspect_file(p, self.cfg.max_sample_bytes, deep=deep)
        if not info.get("exists") or info.get("kind") not in ("file", "bundle"):
            return None
        hits = assess_file(info, self.trusted)
        if not self._signature_gate(hits, [info]):
            return None
        if not hits:
            return None
        sha = info.get("sha256")
        artifacts = [Artifact("A1", "file", label=p.name, path=str(p), sha256=sha)]
        running = processes_running({str(p)} | ({info["main_executable"]} if info.get("main_executable") else set()))
        for i, r in enumerate(running[:5]):
            artifacts.append(Artifact(f"A{i + 2}", "process", label=r.get("name") or "?", pid=r["pid"],
                                      create_time=r.get("create_time"), path=r.get("exe")))
        evidence = {"file": public_view(info),
                    "running_processes": [{"pid": r["pid"], "name": r.get("name")} for r in running[:5]]}
        kind = "App" if info.get("kind") == "bundle" else "File"
        return Finding("file", f"file:{p}:{sha}", f"file:{sha}" if sha else f"file:{p}",
                       f"{kind} {p.name}", evidence, hits, artifacts)

    # ------------------------------------------------------------ processes
    def check_process(self, proc: dict, deep: bool = False) -> Finding | None:
        pid = proc.get("pid")
        if pid is None or pid in self.safety._protected_pids:
            return None
        exe = proc.get("exe") or ""
        cmdline = proc.get("cmdline") or []
        if exe and self.safety.skip_scan(exe):
            return None
        if is_interpreter(exe) and any(self.safety.skip_scan(a) for a in cmdline[1:3] if "/" in a):
            return None
        cheap = assess_process_cheap(proc, self.trusted)
        if not deep and not any(h.score > 0 for h in cheap):
            return None

        details = process_details(pid)
        exe_info = inspect_file(exe, self.cfg.max_sample_bytes, deep=False) if exe and not is_system_path(exe) else None
        script_info = None
        if is_interpreter(exe or proc.get("name")):
            script = script_argument(cmdline)
            if script and "/" in script and not is_system_path(script) and os.path.isfile(script):
                script_info = inspect_file(script, self.cfg.max_sample_bytes, deep=False)
        hits = assess_process(proc, details, exe_info, script_info, self.trusted)
        if not self._signature_gate(hits, [exe_info, script_info]):
            return None
        finding_score = Finding("process", "", "", "", {}, hits).score
        if finding_score <= 0 and not any(h.signature for h in hits):
            return None

        name = proc.get("name") or os.path.basename(exe) or "?"
        artifacts = [Artifact("A1", "process", label=name, pid=pid, create_time=proc.get("create_time"), path=exe or None)]
        if exe_info and exe_info.get("exists") and not is_system_path(exe) and not is_interpreter(exe):
            artifacts.append(Artifact(f"A{len(artifacts) + 1}", "file", label=os.path.basename(exe), path=exe,
                                      sha256=exe_info.get("sha256")))
        if script_info and script_info.get("exists"):
            artifacts.append(Artifact(f"A{len(artifacts) + 1}", "file", label=script_info["name"],
                                      path=script_info["path"], sha256=script_info.get("sha256")))

        cmd = " ".join(cmdline)
        normalized = re.sub(r"\d+", "#", cmd)
        evidence = {
            "process": {
                "pid": pid, "ppid": proc.get("ppid"), "name": name, "exe": exe or None,
                "cmdline": cmd[:4000], "user": proc.get("username"), "cpu_percent": proc.get("cpu"),
                "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(proc.get("create_time") or 0)),
            },
            "details": details,
            "executable": _strip_text(exe_info),
            "script": public_view(script_info) if script_info else None,
        }
        exe_sha = (exe_info or {}).get("sha256") or exe
        script_sha = (script_info or {}).get("sha256") or ""
        return Finding("process", f"proc:{exe or name}:{_h(normalized)}",
                       f"proc:{exe_sha}:{script_sha}:{_h(normalized)}",
                       f"Process {name} (pid {pid})", evidence, hits, artifacts)

    # ---------------------------------------------------------- persistence
    def check_launch_item(self, item: dict) -> Finding | None:
        plist = item.get("plist", "")
        if self.safety.skip_scan(plist):
            return None
        program = item.get("program")
        target_info = None
        if program and not is_system_path(program):
            target_info = inspect_file(program, self.cfg.max_sample_bytes, deep=False)
        script_info = None
        script = item.get("script")
        if script and not is_system_path(script) and os.path.isfile(script):
            script_info = inspect_file(script, self.cfg.max_sample_bytes, deep=False)
        hits = assess_launch_item(item, target_info, script_info, self.trusted)
        if not self._signature_gate(hits, [target_info, script_info]):
            return None
        if Finding("persistence", "", "", "", {}, hits).score <= 0 and not any(h.signature for h in hits):
            return None

        label = item.get("label") or item.get("name")
        artifacts = [Artifact("A1", "launchd", label=label, path=plist,
                              extra={"label": item.get("label"), "domain": item.get("domain", "gui")})]
        watched = set()
        for info in (target_info, script_info):
            if info and info.get("exists") and info.get("kind") in ("file", "bundle"):
                artifacts.append(Artifact(f"A{len(artifacts) + 1}", "file", label=info["name"], path=info["path"],
                                          sha256=info.get("sha256")))
                watched.add(info["path"])
        for r in processes_running(watched)[:5]:
            artifacts.append(Artifact(f"A{len(artifacts) + 1}", "process", label=r.get("name") or "?", pid=r["pid"],
                                      create_time=r.get("create_time"), path=r.get("exe")))
        evidence = {"launch_item": item, "program": public_view(target_info) if target_info else None,
                    "script": public_view(script_info) if script_info else None}
        cache = ":".join([item.get("plist_sha256", plist), (target_info or {}).get("sha256") or "",
                          (script_info or {}).get("sha256") or ""])
        return Finding("persistence", f"launchd:{plist}:{item.get('plist_sha256')}", f"launchd:{cache}",
                       f"Launch item {label}", evidence, hits, artifacts)

    def check_profiles(self) -> list[Finding]:
        findings = []
        for path in self.cfg.expand(self.cfg.shell_profiles):
            matches = assess_lines(read_profile(path), path.name)
            if not matches:
                continue
            hits = [h for _, _, hs in matches for h in hs]
            lines = [{"line": n, "text": t[:500]} for n, t, _ in matches]
            digest = _h("\n".join(t for _, t, _ in matches))
            findings.append(Finding("shell_profile", f"profile:{path}:{digest}", f"profile:{digest}",
                                    f"Suspicious lines in {path.name}", {"file": str(path), "lines": lines}, hits))
        return findings

    def check_crontab(self) -> list[Finding]:
        if not self.cfg.check_crontab:
            return []
        lines = list(enumerate(read_crontab(), start=1))
        matches = assess_lines(lines, "crontab")
        if not matches:
            return []
        hits = [h for _, _, hs in matches for h in hs]
        rows = [{"line": n, "text": t[:500]} for n, t, _ in matches]
        digest = _h("\n".join(t for _, t, _ in matches))
        return [Finding("crontab", f"crontab:{digest}", f"crontab:{digest}", "Suspicious crontab entries",
                        {"lines": rows}, hits)]

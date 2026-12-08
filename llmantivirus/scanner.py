"""On-demand scans of processes, persistence and files."""

from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator

import psutil

from llmantivirus.collect.fileinfo import FAT_MAGICS, MACHO_MAGICS, SCRIPT_EXTS
from llmantivirus.collect.persistence import list_launch_items, mounted_volumes
from llmantivirus.collect.processes import list_processes
from llmantivirus.engine import App
from llmantivirus.heuristics import DOUBLE_EXT_RE
from llmantivirus.models import Artifact, Finding, Incident
from llmantivirus.safety import BUNDLE_SUFFIXES, Safety

SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".venv", "venv", "site-packages", ".Trash",
             "Caches", ".cache", ".npm", ".cargo", ".rustup", "DerivedData", ".gradle", ".m2"}
CANDIDATE_EXTS = SCRIPT_EXTS | {".plist", ".dylib", ".so", ".scpt", ".pkg", ".mpkg", ".jar", ".dmg"}
PRIORITY = {"persistence": 0, "process": 1, "file": 2, "shell_profile": 3, "crontab": 3}


def is_candidate(p: Path) -> bool:
    """Cheap pre-filter: only programs, scripts and tiny files are worth inspecting."""
    try:
        st = p.lstat()
    except OSError:
        return False
    if not p.is_file() or p.is_symlink():
        return False
    ext = p.suffix.lower()
    if ext in CANDIDATE_EXTS or DOUBLE_EXT_RE.search(p.name):
        return True
    if st.st_mode & 0o111 or st.st_size <= 4096:
        return True
    if not ext and st.st_size > 0:
        try:
            with open(p, "rb") as f:
                head = f.read(4)
            return head in MACHO_MAGICS or head in FAT_MAGICS or head.startswith(b"#!")
        except OSError:
            return False
    return False


def bundle_root(path: str) -> str:
    """Map a path inside an app bundle to the bundle itself."""
    parts = Path(path).parts
    for i, part in enumerate(parts):
        if part.lower().endswith(BUNDLE_SUFFIXES):
            return str(Path(*parts[: i + 1]))
    return path


def iter_candidates(root: Path, safety: Safety, max_files: int, newer_than: float = 0) -> Iterator[Path]:
    if root.is_file() or root.name.lower().endswith(BUNDLE_SUFFIXES):
        yield root
        return
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        if safety.skip_scan(dp):
            dirnames[:] = []
            continue
        keep = []
        for d in dirnames:
            if d.lower().endswith(BUNDLE_SUFFIXES):
                bp = dp / d
                try:
                    if bp.stat().st_mtime >= newer_than:
                        yield bp
                except OSError:
                    pass
            elif d not in SKIP_DIRS:
                keep.append(d)
        dirnames[:] = keep
        for name in filenames:
            count += 1
            if count > max_files:
                return
            p = dp / name
            if newer_than:
                try:
                    if p.lstat().st_mtime < newer_than:
                        continue
                except OSError:
                    continue
            if is_candidate(p):
                yield p


def artifact_alive(a: Artifact) -> bool:
    if a.kind == "process":
        try:
            p = psutil.Process(a.pid)
            return not a.create_time or abs(p.create_time() - a.create_time) <= 1.0
        except (psutil.Error, TypeError, ValueError):
            return False
    return bool(a.path) and (os.path.exists(a.path) or os.path.islink(a.path))


@dataclass
class ScanReport:
    started: float = field(default_factory=time.time)
    finished: float = 0.0
    processes: int = 0
    launch_items: int = 0
    files: int = 0
    findings: list[Finding] = field(default_factory=list)
    incidents: list[Incident] = field(default_factory=list)


def collect_findings(app: App, paths: list[Path], *, processes=True, persistence=True, volumes=True,
                     newer_than: float = 0, report: ScanReport | None = None,
                     progress: Callable[[str], None] | None = None) -> list[Finding]:
    det, cfg = app.detector, app.cfg
    report = report or ScanReport()
    say = progress or (lambda _m: None)
    findings: list[Finding] = []

    if processes:
        say("Checking running processes…")
        procs = list_processes(sample_cpu=True)
        report.processes = len(procs)
        with ThreadPoolExecutor(8) as pool:
            findings += [f for f in pool.map(det.check_process, procs) if f]

    if persistence:
        say("Checking launch agents, daemons, shell profiles and cron…")
        items = list_launch_items(cfg.expand(cfg.persistence_dirs))
        report.launch_items = len(items)
        with ThreadPoolExecutor(8) as pool:
            findings += [f for f in pool.map(det.check_launch_item, items) if f]
        findings += det.check_profiles() + det.check_crontab()

    roots = list(paths)
    if volumes and cfg.watch_volumes:
        roots += mounted_volumes()
    files: list[Path] = []
    for root in roots:
        root = Path(root).expanduser()
        if not root.exists():
            continue
        say(f"Scanning {root}…")
        try:
            files += list(iter_candidates(root, app.safety, cfg.max_scan_files, newer_than))
        except PermissionError:
            say(f"  no permission to read {root} (grant Full Disk Access to your terminal)")
    report.files = len(files)
    with ThreadPoolExecutor(8) as pool:
        findings += [f for f in pool.map(det.check_file, files) if f]
    return findings


def handle_findings(app: App, findings: list[Finding]) -> list[Incident]:
    """Run findings through the engine, most complete containment first."""
    incidents = []
    for f in sorted(findings, key=lambda f: (PRIORITY.get(f.kind, 9), -f.score)):
        if f.artifacts and not any(artifact_alive(a) for a in f.artifacts):
            continue  # already removed while handling a related finding
        inc = app.engine.process(f)
        if inc:
            incidents.append(inc)
    return incidents


def run_scan(app: App, paths: list[Path], *, processes=True, persistence=True, volumes=True,
             progress: Callable[[str], None] | None = None) -> ScanReport:
    report = ScanReport()
    report.findings = collect_findings(app, paths, processes=processes, persistence=persistence,
                                       volumes=volumes, report=report, progress=progress)
    threshold = min(app.cfg.llm_min_score, app.cfg.alert_min_score)
    serious = [f for f in report.findings if f.score >= threshold or f.signature]
    if progress and serious:
        progress(f"Analysing {len(serious)} suspicious item(s)"
                 + (f" with Claude ({app.cfg.model})…" if app.analyst.available else " with LLM Antivirus's rules…"))
    report.incidents = handle_findings(app, report.findings)
    report.finished = time.time()
    return report

"""Continuous protection: watches processes, files, launch items and new disks."""

from __future__ import annotations

import logging
import queue
import threading
import time
from pathlib import Path

import psutil

from llmantivirus.collect.persistence import list_launch_items, mounted_volumes, read_launch_item
from llmantivirus.engine import App
from llmantivirus.scanner import bundle_root, collect_findings, handle_findings, is_candidate, iter_candidates

log = logging.getLogger("llmantivirus.monitor")

IGNORED_SUFFIXES = (".crdownload", ".download", ".part", ".partial", ".swp", ".tmp", ".ds_store", "-journal", "-wal", "-shm")


class Monitor:
    def __init__(self, app: App):
        self.app = app
        self.cfg = app.cfg
        self.findings: queue.Queue = queue.Queue()
        self.stop_event = threading.Event()
        self._pending: dict[str, float] = {}
        self._pending_lock = threading.Lock()
        self._seen_procs: set[tuple[int, float]] = set()
        self._hot_checked: set[tuple[int, float]] = set()
        self._launch_state: dict[str, str] = {}
        self._volumes: set[str] = set()
        self._observer = None
        self.started = time.time()
        self.persistence_dirs = [p for p in self.cfg.expand(self.cfg.persistence_dirs)]
        self.status = {"processes": 0, "files_checked": 0, "last_sweep": None}

    # --------------------------------------------------------------- start
    def start(self) -> None:
        self.app.alerter.info(f"LLM Antivirus monitor starting (mode: {self.cfg.mode}{', dry run' if self.cfg.dry_run else ''}; "
                              f"analyst: {'Claude ' + self.cfg.model if self.app.analyst.available else 'rules only — ' + str(self.app.analyst.disabled_reason)})")
        workers = [self._worker for _ in range(2)]
        loops = [self._baseline, self._persistence_loop, self._debounce_loop] + workers
        if self.cfg.scan_processes:
            loops.append(self._process_loop)
        if self.cfg.watch_volumes:
            loops.append(self._volume_loop)
        for fn in loops:
            threading.Thread(target=self._guard(fn), name=fn.__name__, daemon=True).start()
        self._start_fs_watch()

    def stop(self) -> None:
        self.stop_event.set()
        if self._observer is not None:
            self._observer.stop()

    def _guard(self, fn):
        def run():
            try:
                fn()
            except Exception:
                log.exception("monitor thread %s crashed", fn.__name__)
                self.app.alerter.info(f"Internal error in {fn.__name__}; see log", level="error")
        return run

    def enqueue(self, finding) -> None:
        if finding is None:
            return
        threshold = min(self.cfg.llm_min_score, self.cfg.alert_min_score)
        if finding.score >= threshold or finding.signature:
            self.findings.put(finding)

    def _worker(self) -> None:
        while not self.stop_event.is_set():
            try:
                f = self.findings.get(timeout=1)
            except queue.Empty:
                continue
            try:
                handle_findings(self.app, [f])
            except Exception:
                log.exception("failed to handle %s", f.title)

    # ------------------------------------------------------------ baseline
    def _baseline(self) -> None:
        """Start-up sweep: files changed recently in the watched folders."""
        newer = time.time() - self.cfg.recent_days * 86400
        roots = self.cfg.expand(self.cfg.watch_paths)
        findings = collect_findings(self.app, roots, processes=False, persistence=False, volumes=False,
                                    newer_than=newer)
        for f in findings:
            self.enqueue(f)
        for f in self.app.detector.check_profiles() + self.app.detector.check_crontab():
            self.enqueue(f)
        self.app.alerter.info(f"Baseline check of recent files done ({len(findings)} item(s) flagged by rules)")

    # ----------------------------------------------------------- processes
    def _process_loop(self) -> None:
        det = self.app.detector
        attrs = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]
        while not self.stop_event.is_set():
            current: set[tuple[int, float]] = set()
            count = 0
            for p in psutil.process_iter(attrs, ad_value=None):
                info = dict(p.info)
                info["cmdline"] = info.get("cmdline") or []
                ident = (info["pid"], info.get("create_time") or 0.0)
                current.add(ident)
                count += 1
                try:
                    info["cpu"] = p.cpu_percent(None)
                except psutil.Error:
                    info["cpu"] = None
                new = ident not in self._seen_procs
                hot = (info["cpu"] or 0) > 80 and ident not in self._hot_checked
                if not new and not hot:
                    continue
                self._seen_procs.add(ident)
                if hot:
                    self._hot_checked.add(ident)
                try:
                    self.enqueue(det.check_process(info))
                except Exception:
                    log.exception("process check failed for pid %s", info["pid"])
            self._seen_procs &= current
            self._hot_checked &= current
            self.status.update(processes=count, last_sweep=time.time())
            self.stop_event.wait(self.cfg.process_interval)

    # --------------------------------------------------------- persistence
    def _persistence_loop(self) -> None:
        det = self.app.detector
        while not self.stop_event.is_set():
            for item in list_launch_items(self.persistence_dirs):
                digest = item.get("plist_sha256", "")
                if self._launch_state.get(item["plist"]) == digest:
                    continue
                first_seen = item["plist"] not in self._launch_state
                self._launch_state[item["plist"]] = digest
                if not first_seen and self._started_long_ago():
                    self.app.alerter.info(f"Launch item changed or added: {item['plist']}")
                self.enqueue(det.check_launch_item(item))
            self.stop_event.wait(self.cfg.persistence_interval)

    def _started_long_ago(self) -> bool:
        return time.time() - self.started > 5

    # ---------------------------------------------------------- new disks
    def _volume_loop(self) -> None:
        self._volumes = {str(v) for v in mounted_volumes()}
        while not self.stop_event.wait(5):
            vols = {str(v) for v in mounted_volumes()}
            for v in sorted(vols - self._volumes):
                self.app.alerter.info(f"New disk mounted: {v} — scanning it")
                root = Path(v)
                try:
                    for child in root.iterdir():
                        if child.name.lower().endswith(".app") or is_candidate(child):
                            self.enqueue(self.app.detector.check_file(child))
                        elif child.is_dir() and not child.is_symlink():
                            for c in iter_candidates(child, self.app.safety, 2000):
                                self.enqueue(self.app.detector.check_file(c))
                except OSError as e:
                    log.warning("cannot scan %s: %s", v, e)
            self._volumes = vols

    # --------------------------------------------------------- file events
    def _start_fs_watch(self) -> None:
        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer
        except ImportError:
            self.app.alerter.info("watchdog is not installed; real-time file watching is off", level="warning")
            return
        monitor = self

        class Handler(FileSystemEventHandler):
            def on_any_event(self, event):
                if event.event_type in ("deleted", "opened", "closed_no_write"):
                    return
                path = getattr(event, "dest_path", "") or event.src_path
                monitor.touch(path if isinstance(path, str) else path.decode(), event.is_directory)

        observer = Observer()
        watched = []
        for root in self.cfg.expand(self.cfg.watch_paths) + self.persistence_dirs:
            r = root.resolve() if root.exists() else root
            if not r.exists() or str(r) in watched:
                continue
            try:
                observer.schedule(Handler(), str(r), recursive=True)
                watched.append(str(r))
            except (OSError, PermissionError) as e:
                self.app.alerter.info(f"Cannot watch {r}: {e}", level="warning")
        observer.daemon = True
        observer.start()
        self._observer = observer
        self.app.alerter.info(f"Watching {', '.join(watched)}")

    def touch(self, path: str, is_dir: bool = False) -> None:
        low = path.lower()
        if low.endswith(IGNORED_SUFFIXES) or "/.ds_store" in low:
            return
        root = bundle_root(path)
        if is_dir and root == path and not low.endswith(".app"):
            return
        if self.app.safety.skip_scan(root):
            return
        with self._pending_lock:
            self._pending[root] = time.time() + 2.0  # let downloads/writes settle

    def _debounce_loop(self) -> None:
        while not self.stop_event.wait(1.0):
            now = time.time()
            with self._pending_lock:
                due = [p for p, t in self._pending.items() if t <= now]
                for p in due:
                    del self._pending[p]
            for path in due:
                self._check_path(Path(path))

    def _check_path(self, p: Path) -> None:
        if not (p.exists() or p.is_symlink()):
            return
        det = self.app.detector
        if p.suffix == ".plist" and any(p.parent == d.resolve() or p.parent == d for d in self.persistence_dirs):
            item = read_launch_item(p)
            self._launch_state[str(p)] = item.get("plist_sha256", "")
            self.app.alerter.info(f"Launch item written: {p}")
            self.enqueue(det.check_launch_item(item))
            return
        if p.is_dir() and not p.name.lower().endswith(".app"):
            return
        if p.is_dir() or is_candidate(p):
            self.status["files_checked"] = self.status.get("files_checked", 0) + 1
            self.enqueue(det.check_file(p))

    # ------------------------------------------------------------- status
    def snapshot(self) -> dict:
        return {
            "uptime": time.time() - self.started,
            "queue": self.findings.qsize(),
            **self.status,
        }

    def run_forever(self) -> None:
        self.start()
        try:
            while not self.stop_event.wait(1.0):
                pass
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()
            self.app.alerter.info("LLM Antivirus monitor stopped")

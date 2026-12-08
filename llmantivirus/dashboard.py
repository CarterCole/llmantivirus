"""Local web dashboard at http://127.0.0.1:8765.

Bound to loopback only. Every API call needs the per-run token embedded in the
page, the Host header must be loopback (blocks DNS rebinding) and POSTs must
come from the page's own origin (blocks cross-site requests).
"""

from __future__ import annotations

import json
import logging
import queue
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from llmantivirus import __version__
from llmantivirus.engine import App
from llmantivirus.vault import VaultError

log = logging.getLogger("llmantivirus.dashboard")
INDEX = Path(__file__).parent / "web" / "index.html"
ID_RE = r"[A-Za-z0-9\-]{3,40}"


def trim(obj, limit: int = 1500):
    if isinstance(obj, str):
        return obj if len(obj) <= limit else obj[:limit] + f"… [{len(obj) - limit} more characters]"
    if isinstance(obj, dict):
        return {k: trim(v, limit) for k, v in obj.items()}
    if isinstance(obj, list):
        return [trim(v, limit) for v in obj[:60]]
    return obj


class Dashboard:
    def __init__(self, app: App, port: int, monitor=None, scan_fn=None):
        self.app = app
        self.port = port
        self.monitor = monitor
        self.scan_fn = scan_fn
        self.token = secrets.token_urlsafe(24)
        self.server: ThreadingHTTPServer | None = None
        self.scanning = False

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    def state(self) -> dict:
        app = self.app
        a = app.analyst
        return {
            "status": {
                "version": __version__,
                "mode": app.cfg.mode,
                "dry_run": app.cfg.dry_run,
                "monitoring": self.monitor is not None,
                "monitor": self.monitor.snapshot() if self.monitor else None,
                "scanning": self.scanning,
                "can_scan": self.scan_fn is not None,
                "llm": {"available": a.available, "model": app.cfg.model, "reason": a.disabled_reason,
                        "stats": a.stats},
                "counts": app.store.counts(),
                "watch_paths": app.cfg.watch_paths,
            },
            "incidents": [trim(i.to_dict()) for i in app.store.list_incidents(150)],
            "quarantine": app.vault.list(),
            "activity": app.bus.recent(),
        }

    def run_scan(self) -> bool:
        if self.scanning or self.scan_fn is None:
            return False

        def go():
            self.scanning = True
            self.app.bus.publish({"type": "status"})
            try:
                self.scan_fn()
            finally:
                self.scanning = False
                self.app.bus.publish({"type": "status"})

        threading.Thread(target=go, daemon=True).start()
        return True

    def start(self) -> None:
        dash = self
        allowed_hosts = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}
        allowed_origins = {f"http://{h}" for h in allowed_hosts}

        class Handler(BaseHTTPRequestHandler):
            server_version = "llmantivirus"

            def log_message(self, fmt, *args):
                log.debug("dashboard: " + fmt, *args)

            # ---------------------------------------------------- helpers
            def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Content-Security-Policy",
                                 "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                                 "style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
                self.end_headers()
                self.wfile.write(body)

            def _json(self, obj, code: int = 200) -> None:
                self._send(code, json.dumps(obj, default=str).encode())

            def _host_ok(self) -> bool:
                return self.headers.get("Host", "") in allowed_hosts

            def _token_ok(self, token: str | None) -> bool:
                return bool(token) and secrets.compare_digest(token, dash.token)

            # ------------------------------------------------------- GET
            def do_GET(self):
                if not self._host_ok():
                    return self._send(403, b"forbidden host", "text/plain")
                url = urlparse(self.path)
                if url.path == "/":
                    html = INDEX.read_text().replace("__LLMAV_TOKEN__", dash.token)
                    return self._send(200, html.encode(), "text/html; charset=utf-8")
                if url.path == "/api/state":
                    if not self._token_ok(self.headers.get("X-LLMAV-Token")):
                        return self._json({"error": "bad token"}, 403)
                    return self._json(dash.state())
                if url.path == "/api/events":
                    if not self._token_ok((parse_qs(url.query).get("token") or [None])[0]):
                        return self._json({"error": "bad token"}, 403)
                    return self._events()
                return self._json({"error": "not found"}, 404)

            def _events(self):
                q = dash.app.bus.subscribe()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                try:
                    self.wfile.write(b"retry: 3000\n\n")
                    self.wfile.flush()
                    while True:
                        try:
                            event = q.get(timeout=15)
                            data = json.dumps(trim(event), default=str)
                            self.wfile.write(f"data: {data}\n\n".encode())
                        except queue.Empty:
                            self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    dash.app.bus.unsubscribe(q)

            # ------------------------------------------------------ POST
            def do_POST(self):
                if not self._host_ok():
                    return self._send(403, b"forbidden host", "text/plain")
                origin = self.headers.get("Origin")
                if origin is not None and origin not in allowed_origins:
                    return self._json({"error": "forbidden origin"}, 403)
                if not self._token_ok(self.headers.get("X-LLMAV-Token")):
                    return self._json({"error": "bad token"}, 403)
                path = urlparse(self.path).path
                engine = dash.app.engine
                try:
                    if m := re.fullmatch(rf"/api/incidents/({ID_RE})/(approve|dismiss|revert)", path):
                        inc = getattr(engine, m.group(2))(m.group(1))
                        return self._json({"ok": True, "incident": trim(inc.to_dict())})
                    if m := re.fullmatch(rf"/api/quarantine/({ID_RE})/restore", path):
                        meta = dash.app.responder.restore(m.group(1), force=False)
                        dash.app.alerter.info(f"Restored {meta['restored_to']} from quarantine ({m.group(1)})")
                        return self._json({"ok": True, "item": meta})
                    if path == "/api/scan":
                        started = dash.run_scan()
                        return self._json({"ok": started, "error": None if started else "a scan is already running"})
                except (KeyError, ValueError, VaultError) as e:
                    return self._json({"ok": False, "error": str(e).strip("'\"")}, 400)
                return self._json({"error": "not found"}, 404)

        self.server = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, name="dashboard", daemon=True).start()

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()

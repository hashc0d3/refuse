from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from behavioral_analyzer.config import Settings
from behavioral_analyzer.state import StateStore


def _handler(store: StateStore, html: bytes):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                self._send(200, "text/html; charset=utf-8", html)
                return
            if path == "/api/state":
                body = json.dumps(store.snapshot(), ensure_ascii=False).encode("utf-8")
                self._send(200, "application/json; charset=utf-8", body)
                return
            self.send_error(404)

        def log_message(self, fmt: str, *args) -> None:
            return

        def _send(self, code: int, content_type: str, body: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

    return Handler


class ReusableServer(ThreadingHTTPServer):
    allow_reuse_address = True


def start_web(store: StateStore, settings: Settings) -> tuple[ReusableServer, int]:
    html_path = Path(__file__).with_name("index.html")
    html = html_path.read_bytes()
    handler = _handler(store, html)
    last_error: Exception | None = None
    for port in range(settings.web_port, settings.web_port + 10):
        try:
            server = ReusableServer((settings.web_host, port), handler)
            break
        except OSError as exc:
            last_error = exc
    else:
        raise RuntimeError(f"Не удалось занять порт веб-интерфейса: {last_error}")
    threading.Thread(target=server.serve_forever, name="bha-web", daemon=True).start()
    return server, int(server.server_address[1])

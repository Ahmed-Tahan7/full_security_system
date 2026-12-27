import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer


class CallbackListener:
    """Tiny local HTTP server that records which tokens it received."""

    def __init__(self, host="0.0.0.0", port=0, origin="server"):
        # `origin` = where the callback FIRES, which decides the host the
        # target dials back to:
        #   "browser" — payload runs in a browser on the host (XSS/DOM) -> 127.0.0.1
        #   "server"  — payload runs in the target server/container (SSRF, OS cmd)
        #               -> an address reachable from inside the container.
        # CALLBACK_HOST overrides both; otherwise per-origin env vars apply.
        self.origin = origin
        self._hits = set()
        self._lock = threading.Lock()
        handler = self._make_handler()
        self.server = HTTPServer((host, port), handler)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def _make_handler(self):
        listener = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                token = self.path.strip("/").split("/")[-1]
                with listener._lock:
                    listener._hits.add(token)
                self.send_response(200)
                self.end_headers()

            def log_message(self, fmt, *args):
                pass  # keep test output quiet

        return Handler

    def start(self):
        self.thread.start()

    def stop(self):
        self.server.shutdown()

    def received(self, token: str) -> bool:
        with self._lock:
            return token in self._hits

    @property
    def callback_url(self) -> str:
        override = os.getenv("CALLBACK_HOST")
        if override:
            host = override
        elif self.origin == "browser":
            # Browser on the host dials back to the host loopback.
            host = os.getenv("CALLBACK_HOST_BROWSER", "127.0.0.1")
        else:
            # Server inside the container dials back to the host; on Docker
            # Desktop that's host.docker.internal, on a Linux lab 172.17.0.1.
            host = os.getenv("CALLBACK_HOST_SERVER", "host.docker.internal")
        return f"http://{host}:{self.port}"

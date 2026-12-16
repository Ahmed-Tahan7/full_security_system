import threading
from http.server import BaseHTTPRequestHandler, HTTPServer


class CallbackListener:
    """Tiny local HTTP server that records which tokens it received."""

    def __init__(self, host="127.0.0.1", port=0):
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
        return f"http://127.0.0.1:{self.port}"

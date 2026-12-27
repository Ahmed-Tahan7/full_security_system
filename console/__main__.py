"""python -m console    then open http://127.0.0.1:8080"""
import os
import socket

import uvicorn

from .app import create_app

if __name__ == "__main__":
    # Local only on purpose: this page can start Red runs and carry out Blue actions.
    port = int(os.getenv("CONSOLE_PORT", "8080"))
    with socket.socket() as probe:
        if probe.connect_ex(("127.0.0.1", port)) == 0:
            raise SystemExit(f"Port {port} is already in use, probably by a console that is still running with the old "
                             "settings.\nStop it first: press Ctrl+C in its window or terminal. Then start again.")
    print(f"Console: http://127.0.0.1:{port}")
    uvicorn.run(create_app(), host="127.0.0.1", port=port, log_level="warning")

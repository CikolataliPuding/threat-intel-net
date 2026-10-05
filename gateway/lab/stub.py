"""Target / mgmt stub — needed for this test only (stands in for a honeypot or a mgmt service).

GET /        -> JSON with the client IP as seen by this host (source IP preservation check)
GET /stream  -> one line per second for STREAM_SECONDS (established-connection check)
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAME = os.environ.get("STUB_NAME", "stub")
PORT = int(os.environ.get("STUB_PORT", "8080"))
STREAM_SECONDS = int(os.environ.get("STREAM_SECONDS", "120"))

logger = logging.getLogger("stub")
handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(logging.Formatter("%(message)s"))
logger.addHandler(handler)
logger.setLevel(logging.INFO)


def log(msg: str, **fields: object) -> None:
    record = {"ts": datetime.now(UTC).isoformat(), "service": NAME, "msg": msg, **fields}
    logger.info(json.dumps(record))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        client_ip, client_port = self.client_address[0], self.client_address[1]
        log("request", client_ip=client_ip, client_port=client_port, path=self.path)
        if self.path == "/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            try:
                for i in range(STREAM_SECONDS):
                    self.wfile.write(f"tick {i} client_ip={client_ip}\n".encode())
                    self.wfile.flush()
                    time.sleep(1)
            except OSError as exc:
                log("stream aborted", client_ip=client_ip, error=str(exc))
            return
        body = json.dumps({"server": NAME, "client_ip": client_ip}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    log("listening", port=PORT)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()

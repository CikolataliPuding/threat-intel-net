"""Minimal command receiver inside the gateway — needed for this test only (mechanism b).

No authentication: it only proves that a process without docker.sock can drive ipset when it
listens on the mgmt interface. A real receiver would be the action agent's FirewallAdapter peer.

POST /block   {"ip": "...", "ttl_seconds": 60}
POST /unblock {"ip": "..."}
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import subprocess
import sys
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

IPSET_NAME = os.environ.get("IPSET_NAME", "threatnet_block")
BIND_IP = os.environ["RECEIVER_BIND_IP"]
PORT = int(os.environ.get("RECEIVER_PORT", "9099"))

logger = logging.getLogger("receiver")
handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(logging.Formatter("%(message)s"))
logger.addHandler(handler)
logger.setLevel(logging.INFO)


def log(msg: str, **fields: object) -> None:
    record = {"ts": datetime.now(UTC).isoformat(), "service": "receiver", "msg": msg, **fields}
    logger.info(json.dumps(record))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def _reply(self, code: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        try:
            data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
            ip = str(ipaddress.ip_address(data["ip"]))
        except (ValueError, KeyError) as exc:
            self._reply(400, {"error": str(exc)})
            return
        if self.path == "/block":
            ttl = int(data.get("ttl_seconds", 0))
            cmd = ["ipset", "add", IPSET_NAME, ip, "timeout", str(ttl), "-exist"]
        elif self.path == "/unblock":
            cmd = ["ipset", "del", IPSET_NAME, ip, "-exist"]
        else:
            self._reply(404, {"error": "unknown path"})
            return
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        log(
            "command",
            peer=self.client_address[0],
            cmd=cmd,
            rc=result.returncode,
            stderr=result.stderr,
        )
        self._reply(200 if result.returncode == 0 else 500, {"rc": result.returncode})


if __name__ == "__main__":
    log("listening", bind=BIND_IP, port=PORT)
    ThreadingHTTPServer((BIND_IP, PORT), Handler).serve_forever()

"""Cowrie JSON log -> RawEvent (PROJECT_SPEC Section 10.1 mapping table).

cowrie.session.connect   -> connection
cowrie.login.failed      -> login_failed
cowrie.login.success     -> login_success
cowrie.command.input     -> command
cowrie.session.file_download -> file_download
"""

from __future__ import annotations

from threatnet_shared.schemas import RawEvent

from .base import Parser

EVENT_MAP = {
    "cowrie.session.connect": "connection",
    "cowrie.login.failed": "login_failed",
    "cowrie.login.success": "login_success",
    "cowrie.command.input": "command",
    "cowrie.session.file_download": "file_download",
}


class CowrieParser(Parser):
    sensor_type = "honeypot_ssh"

    def parse(self, line: str) -> RawEvent | None:
        raise NotImplementedError("TODO(spec: Section 10.1)")

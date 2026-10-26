"""Request classification for the HTTP honeypot (PROJECT_SPEC Sections 6 and 10.1, FR-01, T-03).

Every request is classified into one of three event types:

* ``http_exploit_attempt`` - the request carries a known attack pattern (see ``EXPLOIT_RULES``).
* ``login_failed``         - a credential POST to a decoy login form (the honeypot never lets
                             anybody in, so every attempt is a failed login).
* ``http_probe``           - anything else: a scanner touching a decoy path.

Order matters: an attack pattern wins over a credential POST, so a SQL injection in the
``username`` field is an exploit attempt, not just a failed login.

DEVIATION FROM THE ISSUE TEXT (#43): the issue only names ``http_probe`` and
``http_exploit_attempt``. A credential POST is mapped to ``login_failed`` instead of
``http_exploit_attempt`` because ``login_failed`` is scored per attempt (20 + 2 per event, at
most 50, ``policy.yaml > scoring.event_scores``) while ``http_exploit_attempt`` is a flat 60.
Scoring a single wrong password as 60 would over-score ordinary brute-force traffic and would
make the HTTP and SSH honeypots behave differently for the same attacker behaviour.

This module has no dependency on the shared package on purpose: the honeypot container only
needs FastAPI (T-09, the honeypot stays as small as possible).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import unquote_plus

HTTP_PROBE = "http_probe"
HTTP_EXPLOIT_ATTEMPT = "http_exploit_attempt"
LOGIN_FAILED = "login_failed"

_FLAGS = re.IGNORECASE

# Rule name -> pattern. The names are written to the access log and end up in
# ``details.rules`` so an analyst can see WHY a request was an exploit attempt.
EXPLOIT_RULES: dict[str, re.Pattern[str]] = {
    "path_traversal": re.compile(r"\.\.[/\\]", _FLAGS),
    "local_file_inclusion": re.compile(
        r"/etc/(passwd|shadow)\b|\bwin\.ini\b|\bboot\.ini\b", _FLAGS
    ),
    "sql_injection": re.compile(
        r"\bunion\b[\s/*]+\bselect\b"
        r"|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+"
        r"|\bsleep\s*\("
        r"|information_schema"
        r"|;\s*drop\s+table",
        _FLAGS,
    ),
    "xss": re.compile(r"<\s*script\b|javascript:|\bonerror\s*=", _FLAGS),
    "php_code_injection": re.compile(
        r"<\?php|\beval\s*\(|\bbase64_decode\s*\(|php://input", _FLAGS
    ),
    "command_injection": re.compile(
        r"[;|`]\s*(cat|wget|curl|nc|bash|sh|whoami|uname)\b|\$\(", _FLAGS
    ),
    "log4shell": re.compile(r"\$\{[^}]*jndi:", _FLAGS),
    "shellshock": re.compile(r"\(\)\s*\{[^}]*\}\s*;", _FLAGS),
}


def _decode(value: str) -> str:
    """URL-decode twice so a double-encoded payload (``%252e%252e%252f``) is still seen."""
    return unquote_plus(unquote_plus(value))


def matched_rules(parts: Iterable[str]) -> list[str]:
    """Names of the exploit rules that match any of ``parts`` (path, query, body, user agent)."""
    haystack = "\n".join(_decode(part) for part in parts)
    return [name for name, pattern in EXPLOIT_RULES.items() if pattern.search(haystack)]


def classify(*, parts: Iterable[str], has_credentials: bool) -> tuple[str, list[str]]:
    """Return ``(event_type, matched_rule_names)`` for one request."""
    rules = matched_rules(parts)
    if rules:
        return HTTP_EXPLOIT_ATTEMPT, rules
    if has_credentials:
        return LOGIN_FAILED, []
    return HTTP_PROBE, []

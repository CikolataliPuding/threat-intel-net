"""Password masking (PROJECT_SPEC Section 20.2). Plaintext passwords are NEVER stored or sent.

Short-password rule: if the password length is at most MIN_REVEAL_LENGTH, no character is
revealed; otherwise first+last character would largely expose 2- and 3-character passwords
(NFR-11).
"""

from __future__ import annotations

import hashlib
import hmac
import os

MIN_REVEAL_LENGTH = 4


class MaskingKeyError(RuntimeError):
    """PASSWORD_HMAC_KEY is missing or empty."""


def _hmac_key() -> bytes:
    key = os.environ.get("PASSWORD_HMAC_KEY", "")
    if not key:
        raise MaskingKeyError(
            "PASSWORD_HMAC_KEY must not be empty; agent must not start (Section 20.2)"
        )
    return key.encode()


def mask_password(password: str) -> dict[str, str | int]:
    digest = hmac.new(_hmac_key(), password.encode(), hashlib.sha256).hexdigest()
    if len(password) <= MIN_REVEAL_LENGTH:
        masked = "*" * max(len(password), 1)
    else:
        masked = f"{password[0]}{'*' * (len(password) - 2)}{password[-1]}"
    return {"password_masked": masked, "password_hmac": digest, "password_length": len(password)}

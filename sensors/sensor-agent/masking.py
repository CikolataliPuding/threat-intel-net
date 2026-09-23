"""Şifre maskeleme (PROJECT_SPEC Bölüm 20.2). Açık metin şifre ASLA saklanmaz/gönderilmez."""
from __future__ import annotations

import hashlib
import hmac
import os


def mask_password(password: str) -> dict[str, str | int]:
    key = os.environ["PASSWORD_HMAC_KEY"].encode()
    digest = hmac.new(key, password.encode(), hashlib.sha256).hexdigest()
    masked = (
        f"{password[0]}{'*' * max(len(password) - 2, 0)}{password[-1]}"
        if len(password) >= 2
        else "*"
    )
    return {"password_masked": masked, "password_hmac": digest, "password_length": len(password)}

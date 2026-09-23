"""NFR-11: açık metin şifre hiçbir yerde bulunmaz."""
import os

os.environ.setdefault("PASSWORD_HMAC_KEY", "test-key")

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sensors" / "sensor-agent"))

from masking import mask_password


def test_password_never_stored_in_clear() -> None:
    out = mask_password("123456")
    assert "123456" not in str(out)
    assert out["password_length"] == 6
    assert out["password_masked"] == "1****6"
    assert len(str(out["password_hmac"])) == 64


def test_same_password_same_hmac() -> None:
    assert mask_password("hunter2") == mask_password("hunter2")

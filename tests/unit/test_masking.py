"""NFR-11: no plaintext password anywhere (PROJECT_SPEC Section 20.2)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sensors" / "sensor-agent"))

from masking import MaskingKeyError, mask_password


@pytest.fixture(autouse=True)
def _key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PASSWORD_HMAC_KEY", "test-key")


def test_password_never_stored_in_clear() -> None:
    out = mask_password("123456")
    assert "123456" not in str(out)
    assert out["password_length"] == 6
    assert out["password_masked"] == "1****6"
    assert len(str(out["password_hmac"])) == 64


def test_same_password_same_hmac() -> None:
    assert mask_password("hunter2") == mask_password("hunter2")


@pytest.mark.parametrize("pw", ["a", "ab", "abc", "abcd"])
def test_short_passwords_fully_masked(pw: str) -> None:
    out = mask_password(pw)
    assert out["password_masked"] == "*" * len(pw)
    assert not any(ch in str(out["password_masked"]) for ch in pw)


def test_empty_password() -> None:
    assert mask_password("")["password_masked"] == "*"


def test_empty_key_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PASSWORD_HMAC_KEY", "")
    with pytest.raises(MaskingKeyError):
        mask_password("secret")

"""Retention periods come from policy.yaml (Section 20.3, 17.2); SQL is in the integration test."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from threatnet_engine.persistence.retention import RetentionPolicy

POLICY = Path(__file__).resolve().parents[2] / "policy" / "policy.yaml"


def test_defaults_match_section_20_3() -> None:
    assert RetentionPolicy() == RetentionPolicy(30, 30, 365, 365, 90)


def test_repository_policy_parses() -> None:
    retention = yaml.safe_load(POLICY.read_text(encoding="utf-8"))["retention"]
    assert RetentionPolicy.from_policy(retention) == RetentionPolicy()


def test_partial_override_for_the_demo() -> None:
    assert RetentionPolicy.from_policy({"events_days": 1}).events_days == 1


@pytest.mark.parametrize("bad", [{"events_days": 0}, {"unknown_days": 3}])
def test_invalid_rejected(bad: dict[str, int]) -> None:
    with pytest.raises((ValueError, TypeError)):
        RetentionPolicy.from_policy(bad)

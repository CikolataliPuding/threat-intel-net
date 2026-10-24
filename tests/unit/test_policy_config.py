"""policy.yaml validation and hot reload (Section 17.3, ADR-011)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml
from engine_fakes import ROOT
from threatnet_engine.config.policy import (
    PolicyError,
    PolicyStore,
    ReloadOutcome,
    parse_policy,
)

SHIPPED = (ROOT / "policy" / "policy.yaml").read_text(encoding="utf-8")


def variant(**changes: object) -> str:
    """The shipped policy with dotted keys replaced, e.g. variant(**{"decision.approval_threshold": 90})."""
    data = yaml.safe_load(SHIPPED)
    for dotted, value in changes.items():
        *path, last = dotted.split(".")
        node = data
        for key in path:
            node = node[key]
        node[last] = value
    return yaml.safe_dump(data, sort_keys=False)


def test_shipped_policy_is_valid() -> None:
    loaded = parse_policy(SHIPPED)
    assert loaded.config.decision.auto_block_threshold == 80
    assert loaded.raw["enrichment"]["timeout_seconds"] == 3  # sections stay readable as mappings


@pytest.mark.parametrize(
    "changes",
    [
        {"scoring.weights.behavior": 0.5},  # weights no longer add up to 1
        {"decision.approval_threshold": 80},  # not below auto_block_threshold
        {"decision.auto_block_threshold": 101},
        {"decision.zone_rules.internal": "block"},
        {"decision.typo_threshold": 70},  # unknown key in a strict section
        {"ttl.max_seconds": 60},  # below initial_seconds
        {"scoring.spread_scores": {"two": 60}},
        {"scoring.source_confidence": {"honeypot_ssh": 1.0}},  # no default
        {"whitelist_static": ["not-a-network"]},
    ],
)
def test_invalid_policies_are_rejected(changes: dict[str, object]) -> None:
    with pytest.raises(PolicyError):
        parse_policy(variant(**changes))


def test_enrichment_section_accepts_keys_owned_by_the_enrichment_code() -> None:
    text = variant(**{"enrichment.rate_limits": {"abuseipdb": {"per_day": 1000}}})
    assert parse_policy(text).raw["enrichment"]["rate_limits"]["abuseipdb"]["per_day"] == 1000


def test_not_yaml() -> None:
    with pytest.raises(PolicyError):
        parse_policy("version: [unclosed")


def write(path: Path, text: str, mtime: float) -> None:
    path.write_text(text, encoding="utf-8")
    os.utime(path, (mtime, mtime))


def test_reload_rules(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    write(path, variant(version=1), 1000)
    store = PolicyStore(path)
    held = store.current  # an event in flight keeps this object (atomic swap)

    assert store.reload_if_changed().outcome == ReloadOutcome.UNCHANGED

    write(path, variant(version=2, **{"scoring.weights.behavior": 0.9}), 1001)
    result = store.reload_if_changed()
    assert (result.outcome, store.current.version) == (ReloadOutcome.INVALID, 1)

    write(path, variant(version=1, **{"decision.auto_block_threshold": 90}), 1002)
    result = store.reload_if_changed()
    assert (result.outcome, store.current.version) == (ReloadOutcome.VERSION_NOT_INCREASED, 1)

    write(path, variant(version=2, **{"decision.auto_block_threshold": 90}), 1003)
    result = store.reload_if_changed()
    assert (result.outcome, store.current.version) == (ReloadOutcome.LOADED, 2)
    assert store.current.config.decision.auto_block_threshold == 90
    assert held.version == 1  # the old object was not modified


def test_engine_does_not_start_without_a_valid_policy(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text("version: 1\n", encoding="utf-8")
    with pytest.raises(PolicyError):
        PolicyStore(path)

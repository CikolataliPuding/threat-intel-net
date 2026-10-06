"""ADR-014 / T-07: the hash chain detects changed, deleted, inserted and reordered rows."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from uuid import UUID

import pytest
from threatnet_engine.persistence.audit import (
    GENESIS_HASH,
    AuditRecord,
    canonical,
    compute_hash,
    normalize_payload,
    verify_records,
)

T0 = datetime(2026, 10, 5, 3, 12, 44, 512000, tzinfo=UTC)


def _chain(n: int) -> list[AuditRecord]:
    records: list[AuditRecord] = []
    prev = GENESIS_HASH
    for i in range(n):
        ts = T0 + timedelta(seconds=i)
        target = f"203.0.113.{i}"
        payload = {"score": 80 + i, "ttl_seconds": 3600}
        h = compute_hash(prev, ts, "system", "BLOCK", target, payload)
        records.append(AuditRecord(i + 1, ts, "system", "BLOCK", target, payload, prev, h))
        prev = h
    return records


def test_intact_chain_verifies() -> None:
    chain = _chain(5)
    result = verify_records(chain)
    assert result.ok
    assert result.checked == 5
    assert result.last_hash == chain[-1].hash


def test_empty_chain_is_intact() -> None:
    assert verify_records([]).ok


def test_changed_row_detected() -> None:
    chain = _chain(5)
    chain[2] = replace(chain[2], payload={"score": 10, "ttl_seconds": 3600})
    result = verify_records(chain)
    assert not result.ok
    assert result.first_bad_id == 3
    assert result.reason == "row content does not match its hash"


def test_changed_actor_detected() -> None:
    chain = _chain(3)
    chain[0] = replace(chain[0], actor="analyst:mallory")
    assert verify_records(chain).first_bad_id == 1


def test_deleted_row_detected() -> None:
    chain = _chain(5)
    del chain[2]
    result = verify_records(chain)
    assert not result.ok
    assert result.first_bad_id == 4
    assert "prev_hash" in str(result.reason)


def test_rewritten_row_with_recomputed_hash_breaks_next_link() -> None:
    chain = _chain(4)
    forged = replace(chain[1], target="198.51.100.1")
    forged = replace(
        forged,
        hash=compute_hash(
            forged.prev_hash, forged.ts, forged.actor, forged.action, forged.target, forged.payload
        ),
    )
    chain[1] = forged
    assert verify_records(chain).first_bad_id == 3


def test_reordered_rows_detected() -> None:
    chain = _chain(4)
    chain[1], chain[2] = chain[2], chain[1]
    assert not verify_records(chain).ok


def test_id_gap_is_not_tampering() -> None:
    chain = _chain(3)
    chain[2] = replace(chain[2], id=10)
    assert verify_records(chain).ok


def test_canonical_form_is_stable() -> None:
    """Changing the canonical form breaks every existing chain (ADR-014)."""
    body = canonical(T0, "system", "BLOCK", "203.0.113.7", {"b": 1, "a": "ç"})
    assert (
        body
        == (
            '{"action":"BLOCK","actor":"system","payload":{"a":"ç","b":1},'
            '"target":"203.0.113.7","ts":"2026-10-05T03:12:44.512000+00:00"}'
        ).encode()
    )
    # Pinned value: if this changes, existing chains no longer verify.
    assert compute_hash(GENESIS_HASH, T0, "system", "BLOCK", "203.0.113.7", {}) == PINNED_HASH


PINNED_HASH = "917ceeded2885cd8bf6fb1001570c238b9312ec391e055a4be41ac80adbad121"


def test_timezone_of_input_does_not_change_hash() -> None:
    local = T0.astimezone(timezone(timedelta(hours=3)))
    assert compute_hash(GENESIS_HASH, T0, "a", "b", "c", {}) == compute_hash(
        GENESIS_HASH, local, "a", "b", "c", {}
    )


def test_naive_timestamp_rejected() -> None:
    naive = T0.replace(tzinfo=None)
    with pytest.raises(ValueError):
        canonical(naive, "a", "b", "c", {})


def test_unserializable_payload_rejected() -> None:
    payload = {"obj": object()}
    with pytest.raises(TypeError, match="not JSON-serializable"):
        normalize_payload(payload)


def test_payload_normalized_to_json_types() -> None:
    out = normalize_payload(
        {"decision_id": UUID("b1c7e3a0-6f0e-4c1e-9a7b-2f2c1d9e8a11"), "at": T0, "n": 1.5}
    )
    assert out == {
        "decision_id": "b1c7e3a0-6f0e-4c1e-9a7b-2f2c1d9e8a11",
        "at": "2026-10-05T03:12:44.512000Z",
        "n": 1.5,
    }

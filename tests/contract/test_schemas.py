"""Contract test: Section 10 messages vs. the Pydantic contracts and the generated JSON Schema.

Fixtures in tests/fixtures/messages/ are the Section 10 examples. Every producer must emit
messages that validate against shared/threatnet_shared/json_schema/ (Section 29).
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import BaseModel, ValidationError
from threatnet_shared.schemas import BlockCommand, Decision, RawEvent

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from gen_json_schema import MODELS, OUT_DIR, render

FIXTURES = ROOT / "tests" / "fixtures" / "messages"


def fixture(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    return data


def validator(name: str) -> Draft202012Validator:
    schema = json.loads((OUT_DIR / f"{name}.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


@pytest.mark.parametrize("name", list(MODELS))
def test_json_schema_file_is_up_to_date(name: str) -> None:
    path = OUT_DIR / f"{name}.schema.json"
    assert path.read_text(encoding="utf-8") == render(
        MODELS[name]
    ), f"{path.name} is stale: run `python tools/gen_json_schema.py`"


@pytest.mark.parametrize("name", list(MODELS))
def test_section_10_example_is_valid(name: str) -> None:
    data = fixture(name)
    validator(name).validate(data)
    model: type[BaseModel] = MODELS[name]
    parsed = model.model_validate(data)
    # What a producer serializes must also pass the JSON Schema (round trip).
    validator(name).validate(json.loads(parsed.model_dump_json()))


def test_tolerant_reader_accepts_unknown_event_type_and_extra_field() -> None:
    # Section 18.2: unknown event types and new optional fields are not rejected.
    data = fixture("raw_event") | {"event_type": "smb_access", "new_optional_field": 1}
    validator("raw_event").validate(data)
    assert RawEvent.model_validate(data).event_type == "smb_access"


def test_enrichment_provider_fields_stay_flat() -> None:
    from threatnet_shared.schemas import EnrichmentResult

    result = EnrichmentResult.model_validate(fixture("enrichment_result"))
    dumped = result.model_dump(mode="json")["providers"]["abuseipdb"]
    assert dumped["abuse_confidence"] == 92
    assert dumped["cached"] is True
    assert "data" not in dumped


@pytest.mark.parametrize("ttl", [None, 0])
def test_block_requires_positive_ttl(ttl: int | None) -> None:
    # FR-11 / ADR-005: a BLOCK without a TTL would be permanent.
    data = fixture("block_command") | {"ttl_seconds": ttl}
    with pytest.raises(ValidationError):
        BlockCommand.model_validate(data)
    assert not validator("block_command").is_valid(data)
    missing = {k: v for k, v in fixture("block_command").items() if k != "ttl_seconds"}
    assert not validator("block_command").is_valid(missing)


def test_unblock_needs_no_ttl() -> None:
    data = fixture("block_command") | {"action": "UNBLOCK", "ttl_seconds": None}
    validator("block_command").validate(data)
    assert BlockCommand.model_validate(data).ttl_seconds is None


@pytest.mark.parametrize("actor", ["system", "analyst:ayse"])
def test_valid_actor(actor: str) -> None:
    assert BlockCommand.model_validate(fixture("block_command") | {"actor": actor}).actor == actor


@pytest.mark.parametrize("actor", ["root", "analyst:", "analyst:a b", ""])
def test_invalid_actor_rejected(actor: str) -> None:
    # NFR-08: every action is attributable to the system or a named analyst.
    data = fixture("block_command") | {"actor": actor}
    with pytest.raises(ValidationError):
        BlockCommand.model_validate(data)
    assert not validator("block_command").is_valid(data)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("score",), 101),
        (("score",), -1),
        (("breakdown", "behavior"), 101),
        (("policy_version",), 0),
    ],
)
def test_decision_out_of_range_rejected(path: tuple[str, ...], value: int) -> None:
    data = copy.deepcopy(fixture("decision"))
    target = data
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    with pytest.raises(ValidationError):
        Decision.model_validate(data)
    assert not validator("decision").is_valid(data)


def test_decision_score_must_equal_breakdown_total() -> None:
    # ADR-018: a decision whose breakdown does not explain its score is rejected.
    data = copy.deepcopy(fixture("decision"))
    data["breakdown"]["total"] = data["score"] - 1
    with pytest.raises(ValidationError, match="must equal score"):
        Decision.model_validate(data)


def test_section_10_4_example_is_recomputable() -> None:
    # The corrected Section 10.4 example: 0.40*80 + 0.35*92 + 0.25*60 + bonus 10 = 89.2 -> 89.
    b = {"behavior": 80, "reputation": 92, "spread": 60}
    w = {"behavior": 0.40, "reputation": 0.35, "spread": 0.25}
    raw = sum(w[k] * b[k] for k in b) + 10
    data = copy.deepcopy(fixture("decision"))
    data["score"] = 89
    data["breakdown"] |= b | {"repeat_offender_bonus": 10, "total": 89, "weights_used": w}
    decision = Decision.model_validate(data)
    assert decision.score == min(100, round(raw * decision.breakdown.source_confidence))

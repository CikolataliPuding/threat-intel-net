"""QS-11 / NFR-11 / Rule 15: no plaintext password in events, decisions, logs or fixtures.

Search method of QS-11: take known (synthetic) passwords, push them through the sensor
parser and the engine core, and look for them in everything that is stored or published.
Only the HTTP honeypot is covered: `cowrie_parser.py` is not implemented yet (xfail in
tests/contract/test_cowrie_parser.py).
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sensors" / "sensor-agent"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))

from engine_fakes import (
    FakeIndicators,
    FakeProcessed,
    FakeRegistry,
    FakeWhitelist,
    FakeWindows,
    abuse,
    real_policy,
)
from parsers.http_parser import HttpParser
from threatnet_engine.decide.policy import DecisionMaker
from threatnet_engine.normalize.normalizer import Normalizer
from threatnet_engine.pipeline import Pipeline, PipelineContext
from threatnet_engine.score.strategies.weighted import Scorer, WeightedScoringStrategy

HTTP_LINES = (ROOT / "tests" / "fixtures" / "http" / "access.jsonl").read_text().splitlines()


def _clock() -> float:
    """Just after the last line of the fixture, so no event is rejected for clock skew."""
    return datetime(2026, 10, 10, 9, 5, tzinfo=UTC).timestamp()


PLAINTEXT = [json.loads(line)["password"] for line in HTTP_LINES if '"password"' in line]


class _Reputation:
    name = "test_reputation"

    async def process(self, ctx: PipelineContext) -> PipelineContext | None:
        ctx.enrichment = abuse(50)
        return ctx


@pytest.fixture(autouse=True)
def _key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PASSWORD_HMAC_KEY", "test-key")


def test_the_fixture_actually_contains_passwords() -> None:
    assert PLAINTEXT, "QS-11 would pass vacuously without a password in the input"


async def test_passwords_do_not_survive_parser_and_engine(
    caplog: pytest.LogCaptureFixture,
) -> None:
    normalizer = Normalizer(
        real_policy,
        FakeRegistry(),
        FakeProcessed(),
        FakeWhitelist(),
        FakeWindows(),
        FakeIndicators(),
        _clock,
    )
    pipeline = Pipeline([_Reputation(), Scorer(WeightedScoringStrategy()), DecisionMaker(_clock)])
    published: list[str] = []
    caplog.set_level(logging.DEBUG)
    for line in HTTP_LINES:
        raw = HttpParser().parse(line)
        assert raw is not None
        published.append(raw.model_dump_json())  # what goes to the queue
        ctx = await normalizer.normalize(raw, amqp_user_id=raw.sensor_id)
        assert ctx is not None
        published.append(ctx.event.model_dump_json())  # what the engine stores
        result = await pipeline.run(ctx)
        assert result is not None
        assert result.decision is not None
        published.append(result.decision.model_dump_json())  # decisions and audit payloads

    everything = "\n".join(published) + caplog.text
    for password in PLAINTEXT:
        assert password not in everything


def test_message_fixtures_carry_no_plaintext_password_field() -> None:  # Rule 15
    for path in (ROOT / "tests" / "fixtures" / "messages").glob("*.json"):
        assert '"password"' not in path.read_text(), path.name

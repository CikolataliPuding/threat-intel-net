"""FR-06 / Rule 5: no non-public IP ever reaches an external adapter (Section 28)."""

from __future__ import annotations

import fakeredis
import pytest
from enrich_helpers import ENRICHMENT_POLICY, FakePrimary, FakeSecondary, make_ctx
from threatnet_engine.enrich.adapters.mock import MockThreatIntelAdapter
from threatnet_engine.enrich.cache import ReputationCache
from threatnet_engine.enrich.circuit_breaker import CircuitBreaker
from threatnet_engine.enrich.enricher import Enricher, EnrichmentPolicy
from threatnet_engine.enrich.rate_limiter import TokenBucketRateLimiter
from threatnet_shared.enums import Completeness, IPClass, ProviderStatus


def _enricher(primary: FakePrimary, secondary: FakeSecondary) -> Enricher:
    redis = fakeredis.FakeAsyncRedis()
    mock = MockThreatIntelAdapter({"172.30.0.15": {"abuse_confidence": 92, "total_reports": 311}})
    return Enricher(
        [mock, primary, secondary],
        EnrichmentPolicy.from_policy(ENRICHMENT_POLICY),
        ReputationCache(redis),
        CircuitBreaker.from_policy(redis, ENRICHMENT_POLICY, lambda: 0.0),
        TokenBucketRateLimiter(redis, lambda: 0.0),
    )


@pytest.mark.parametrize(
    ("ip", "ip_class"),
    [
        ("172.30.0.15", IPClass.PRIVATE),
        ("10.99.0.5", IPClass.PRIVATE),
        ("192.168.0.10", IPClass.PRIVATE),
        ("127.0.0.1", IPClass.RESERVED),
        ("169.254.0.1", IPClass.RESERVED),
        ("fd00::1", IPClass.PRIVATE),
    ],
)
@pytest.mark.parametrize("event_type", ["login_success", "command", "file_download"])
async def test_private_ip_never_external(ip: str, ip_class: IPClass, event_type: str) -> None:
    primary, secondary = FakePrimary(), FakeSecondary()
    ctx = await _enricher(primary, secondary).process(make_ctx(ip, event_type, ip_class))
    assert primary.calls == secondary.calls == []
    assert ctx.enrichment is not None
    assert ctx.enrichment.providers["abuseipdb"].status == ProviderStatus.NOT_APPLICABLE
    assert ctx.enrichment.providers["virustotal"].status == ProviderStatus.NOT_APPLICABLE


async def test_mislabelled_private_ip_still_not_sent() -> None:
    """Defence in depth: even if the normalizer said "public", 10.x is not sent out."""
    primary, secondary = FakePrimary(), FakeSecondary()
    await _enricher(primary, secondary).process(make_ctx("10.0.0.8", "command", IPClass.PUBLIC))
    assert primary.calls == secondary.calls == []


async def test_lab_ip_gets_mock_reputation() -> None:
    ctx = await _enricher(FakePrimary(), FakeSecondary()).process(
        make_ctx("172.30.0.15", "login_failed", IPClass.PRIVATE)
    )
    assert ctx.enrichment is not None
    mock = ctx.enrichment.providers["mock"]
    assert mock.status == ProviderStatus.OK
    assert mock.data["abuse_confidence"] == 92
    assert ctx.enrichment.completeness == Completeness.FULL

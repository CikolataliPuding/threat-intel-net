"""AbuseIPDB and VirusTotal adapters with respx; tests never go to the internet (Section 29)."""

from __future__ import annotations

import logging

import httpx
import pytest
import respx
from threatnet_engine.enrich.adapters.abuseipdb import AbuseIPDBAdapter
from threatnet_engine.enrich.adapters.base import ConfigError, ProviderError
from threatnet_engine.enrich.adapters.virustotal import VirusTotalAdapter
from threatnet_shared.enums import ProviderStatus

KEY = "test-key-not-real-0123456789"
IP = "8.8.8.8"
ABUSE = "https://api.abuseipdb.com/api/v2/check"
VT = f"https://www.virustotal.com/api/v3/ip_addresses/{IP}"


def _abuse_body(score: object = 92, reports: object = 311) -> dict[str, object]:
    return {
        "data": {
            "ipAddress": IP,
            "abuseConfidenceScore": score,
            "totalReports": reports,
            "countryCode": "XX",
            "usageType": "Data Center/Web Hosting/Transit",
            "isp": "Example ISP",
        }
    }


def _vt_body(**stats: int) -> dict[str, object]:
    return {"data": {"attributes": {"last_analysis_stats": stats}}}


@pytest.fixture
async def client() -> httpx.AsyncClient:
    async with httpx.AsyncClient(timeout=3) as c:
        yield c


@pytest.fixture
def abuse(client: httpx.AsyncClient) -> AbuseIPDBAdapter:
    return AbuseIPDBAdapter(KEY, client, cache_ttl_seconds=21600)


@pytest.fixture
def vt(client: httpx.AsyncClient) -> VirusTotalAdapter:
    return VirusTotalAdapter(KEY, client, cache_ttl_seconds=43200)


@respx.mock
async def test_abuseipdb_ok(abuse: AbuseIPDBAdapter) -> None:
    route = respx.get(ABUSE).mock(return_value=httpx.Response(200, json=_abuse_body()))
    result = await abuse.lookup(IP)
    assert result.status == ProviderStatus.OK
    assert result.data == {
        "abuse_confidence": 92,
        "total_reports": 311,
        "country": "XX",
        "usage_type": "Data Center/Web Hosting/Transit",
        "isp": "Example ISP",
    }
    request = route.calls.last.request
    assert request.url.params["ipAddress"] == IP
    assert request.url.params["maxAgeInDays"] == "90"
    assert request.headers["Key"] == KEY
    assert not abuse.is_negative(result)


@respx.mock
async def test_abuseipdb_no_reports_is_negative(abuse: AbuseIPDBAdapter) -> None:
    respx.get(ABUSE).mock(return_value=httpx.Response(200, json=_abuse_body(0, 0)))
    assert abuse.is_negative(await abuse.lookup(IP))


@pytest.mark.parametrize(
    ("score", "reports"),
    [(101, 1), (-1, 1), ("92", 1), (None, 1), (True, 1), (50, -3), (50.5, 1)],
)
@respx.mock
async def test_abuseipdb_invalid_fields_not_trusted(
    abuse: AbuseIPDBAdapter, score: object, reports: object
) -> None:
    """T-04: out-of-range or wrongly typed fields are an error, never a reputation."""
    respx.get(ABUSE).mock(return_value=httpx.Response(200, json=_abuse_body(score, reports)))
    with pytest.raises(ProviderError) as err:
        await abuse.lookup(IP)
    assert err.value.reason.startswith("invalid_response")
    assert not err.value.counts_as_failure


@respx.mock
async def test_abuseipdb_non_json_body(abuse: AbuseIPDBAdapter) -> None:
    respx.get(ABUSE).mock(return_value=httpx.Response(200, text="<html>"))
    with pytest.raises(ProviderError, match="invalid_response"):
        await abuse.lookup(IP)


@pytest.mark.parametrize(
    ("code", "status", "counts"),
    [
        (429, ProviderStatus.RATE_LIMITED, True),
        (500, ProviderStatus.ERROR, True),
        (503, ProviderStatus.ERROR, True),
        (401, ProviderStatus.ERROR, False),
        (422, ProviderStatus.ERROR, False),
    ],
)
@respx.mock
async def test_http_errors_mapped(
    abuse: AbuseIPDBAdapter, code: int, status: ProviderStatus, counts: bool
) -> None:
    respx.get(ABUSE).mock(return_value=httpx.Response(code))
    with pytest.raises(ProviderError) as err:
        await abuse.lookup(IP)
    assert err.value.status == status
    assert err.value.counts_as_failure is counts


@pytest.mark.parametrize(
    "exc", [httpx.ConnectTimeout("t"), httpx.ReadTimeout("t"), httpx.ConnectError("c")]
)
@respx.mock
async def test_transport_errors_count_as_failure(abuse: AbuseIPDBAdapter, exc: Exception) -> None:
    respx.get(ABUSE).mock(side_effect=exc)
    with pytest.raises(ProviderError) as err:
        await abuse.lookup(IP)
    assert err.value.counts_as_failure


@pytest.mark.parametrize(
    "ip",
    [
        "172.30.0.15",
        "10.0.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.1.1",
        "::1",
        "fe80::1",
        "100.64.0.1",
        "0.0.0.0",
        "not-an-ip",
        "::ffff:10.0.0.1",
    ],
)
@pytest.mark.respx(assert_all_called=False)
async def test_private_ip_never_sent(
    abuse: AbuseIPDBAdapter, vt: VirusTotalAdapter, ip: str, respx_mock: respx.MockRouter
) -> None:
    """FR-06 / Rule 5: no HTTP request for non-public addresses."""
    route = respx_mock.route().mock(return_value=httpx.Response(200, json=_abuse_body()))
    assert (await abuse.lookup(ip)).status == ProviderStatus.NOT_APPLICABLE
    assert (await vt.lookup(ip)).status == ProviderStatus.NOT_APPLICABLE
    assert not route.called


@respx.mock
async def test_virustotal_ratio(vt: VirusTotalAdapter) -> None:
    route = respx.get(VT).mock(
        return_value=httpx.Response(
            200, json=_vt_body(malicious=8, suspicious=4, harmless=60, undetected=20, timeout=0)
        )
    )
    result = await vt.lookup(IP)
    assert result.status == ProviderStatus.OK
    assert result.data["total_engines"] == 92
    assert result.data["malicious_ratio"] == round((8 + 2) / 92, 4)
    assert route.calls.last.request.headers["x-apikey"] == KEY


@respx.mock
async def test_virustotal_unknown_ip_is_negative(vt: VirusTotalAdapter) -> None:
    respx.get(VT).mock(return_value=httpx.Response(404))
    result = await vt.lookup(IP)
    assert result.status == ProviderStatus.OK
    assert result.data["malicious_ratio"] == 0.0
    assert vt.is_negative(result)


@respx.mock
async def test_virustotal_invalid_stats(vt: VirusTotalAdapter) -> None:
    respx.get(VT).mock(return_value=httpx.Response(200, json=_vt_body(malicious=-1)))
    with pytest.raises(ProviderError, match="invalid_response"):
        await vt.lookup(IP)


def test_empty_api_key_rejected(client: httpx.AsyncClient) -> None:
    with pytest.raises(ConfigError):
        AbuseIPDBAdapter("", client, 1)
    with pytest.raises(ConfigError):
        VirusTotalAdapter("", client, 1)


@respx.mock
async def test_api_key_not_logged_or_returned(
    abuse: AbuseIPDBAdapter, caplog: pytest.LogCaptureFixture
) -> None:
    """T-10: the key appears neither in results, errors nor log records."""
    caplog.set_level(logging.DEBUG)
    respx.get(ABUSE).mock(
        side_effect=[httpx.Response(200, json=_abuse_body()), httpx.Response(500)]
    )
    result = await abuse.lookup(IP)
    with pytest.raises(ProviderError) as err:
        await abuse.lookup(IP)
    assert KEY not in result.model_dump_json()
    assert KEY not in str(err.value)
    assert KEY not in caplog.text

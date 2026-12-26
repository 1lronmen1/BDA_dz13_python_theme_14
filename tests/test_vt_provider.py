"""Тесты VT-провайдера — без сети, через requests_mock."""

import pytest
import requests_mock

from szi_api_client.http_client import (
    ApiClient,
    ApiError,
    AuthError,
    NotFoundError,
    RateLimitError,
)
from szi_api_client.providers.base import Provider
from szi_api_client.providers.vt import (
    MALICIOUS_THRESHOLD,
    VT_BASE_URL,
    VirusTotalProvider,
    compute_verdict,
)

IP = "198.51.100.99"
REPORT_URL = f"{VT_BASE_URL}/api/v3/ip_addresses/{IP}"
COMMENTS_URL = f"{VT_BASE_URL}/api/v3/ip_addresses/{IP}/comments"


# ---------------------------------------------------------------------------
# compute_verdict — чистая функция, без сети
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "malicious, suspicious, expected",
    [
        (0, 0, "clean"),
        (0, 1, "suspicious"),
        (1, 0, "suspicious"),
        (MALICIOUS_THRESHOLD - 1, 0, "suspicious"),
        (MALICIOUS_THRESHOLD, 0, "malicious"),
        (12, 3, "malicious"),
    ],
)
def test_compute_verdict(malicious, suspicious, expected):
    assert compute_verdict(malicious, suspicious) == expected


# ---------------------------------------------------------------------------
# Конструктор
# ---------------------------------------------------------------------------
def test_provider_name_and_protocol():
    p = VirusTotalProvider(api_key="key", client=ApiClient(VT_BASE_URL))
    try:
        assert p.name == "vt"
        assert isinstance(p, Provider)
    finally:
        p.close()


def test_missing_api_key_raises_auth_error():
    with pytest.raises(AuthError, match="VT_API_KEY"):
        VirusTotalProvider(api_key=None)


def test_whitespace_api_key_raises_auth_error():
    with pytest.raises(AuthError):
        VirusTotalProvider(api_key="   ")


# ---------------------------------------------------------------------------
# lookup_ip — happy path и ошибки
# ---------------------------------------------------------------------------
@pytest.fixture
def provider():
    client = ApiClient(VT_BASE_URL, headers={"x-apikey": "test-key"}, retries=0)
    p = VirusTotalProvider(api_key="test-key", client=client)
    yield p
    p.close()


def _report_payload(malicious: int, suspicious: int) -> dict:
    return {
        "data": {
            "id": IP,
            "type": "ip_address",
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": 60,
                    "undetected": 5,
                },
                "country": "US",
                "as_owner": "Demo Cloud C",
            },
        }
    }


def _comments_payload(texts):
    return {
        "data": [
            {"type": "comment", "attributes": {"text": t}} for t in texts
        ]
    }


def test_lookup_ip_malicious(provider):
    with requests_mock.Mocker() as m:
        m.get(REPORT_URL, json=_report_payload(12, 3))
        m.get(COMMENTS_URL, json=_comments_payload(["SOC: C2", "SOC: block"]))
        result = provider.lookup_ip(IP)

    assert result["provider"] == "vt"
    assert result["ip"] == IP
    assert result["malicious"] == 12
    assert result["suspicious"] == 3
    assert result["verdict"] == "malicious"
    assert result["raw"]["comments"] == ["SOC: C2", "SOC: block"]
    assert result["raw"]["report"]["data"]["attributes"]["country"] == "US"


def test_lookup_ip_clean(provider):
    with requests_mock.Mocker() as m:
        m.get(REPORT_URL, json=_report_payload(0, 0))
        m.get(COMMENTS_URL, json={"data": []})
        result = provider.lookup_ip(IP)
    assert result["verdict"] == "clean"
    assert result["raw"]["comments"] == []


def test_lookup_ip_404(provider):
    with requests_mock.Mocker() as m:
        m.get(REPORT_URL, status_code=404, json={"error": {"code": "NotFoundError"}})
        with pytest.raises(NotFoundError):
            provider.lookup_ip(IP)


def test_lookup_ip_401(provider):
    with requests_mock.Mocker() as m:
        m.get(
            REPORT_URL,
            status_code=401,
            json={"error": {"code": "WrongCredentialsError", "message": "Wrong API key"}},
        )
        with pytest.raises(AuthError):
            provider.lookup_ip(IP)


def test_lookup_ip_429(provider):
    with requests_mock.Mocker() as m:
        m.get(REPORT_URL, status_code=429, json={"error": "too many"})
        with pytest.raises(RateLimitError):
            provider.lookup_ip(IP)


def test_comments_failure_does_not_break_report(provider):
    """Если comments упали (500) — отчёт всё равно возвращается, comments=[]."""
    with requests_mock.Mocker() as m:
        m.get(REPORT_URL, json=_report_payload(12, 3))
        m.get(COMMENTS_URL, status_code=500, json={"error": "boom"})
        result = provider.lookup_ip(IP)
    assert result["verdict"] == "malicious"
    assert result["raw"]["comments"] == []


def test_unexpected_report_structure_raises_api_error(provider):
    with requests_mock.Mocker() as m:
        m.get(REPORT_URL, json={"data": {"attributes": {}}})   # нет last_analysis_stats
        m.get(COMMENTS_URL, json={"data": []})
        with pytest.raises(ApiError, match="разобрать ответ"):
            provider.lookup_ip(IP)
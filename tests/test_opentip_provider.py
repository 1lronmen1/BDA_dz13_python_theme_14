"""Тесты OpenTIP-провайдера — без сети, через requests_mock."""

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
from szi_api_client.providers.opentip import (
    OPENTIP_BASE_URL,
    OpenTipProvider,
    compute_verdict_from_zone,
)

IP = "198.51.100.99"
URL = f"{OPENTIP_BASE_URL}/api/v1/search/ip"


# ---------------------------------------------------------------------------
# compute_verdict_from_zone — чистая функция
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "zone, expected",
    [
        ("Red", "malicious"),
        ("Orange", "malicious"),
        ("Yellow", "suspicious"),
        ("Green", "clean"),
        ("Grey", "unknown"),
        (None, "unknown"),
        ("", "unknown"),
        ("UnknownColor", "unknown"),
        ("  red  ", "malicious"),
    ],
)
def test_compute_verdict_from_zone(zone, expected):
    assert compute_verdict_from_zone(zone) == expected


# ---------------------------------------------------------------------------
# Конструктор
# ---------------------------------------------------------------------------
def test_provider_name_and_protocol():
    p = OpenTipProvider(api_key="key", client=ApiClient(OPENTIP_BASE_URL))
    try:
        assert p.name == "opentip"
        assert isinstance(p, Provider)
    finally:
        p.close()


def test_missing_api_key_raises_auth_error():
    with pytest.raises(AuthError, match="OPENTIP_API_KEY"):
        OpenTipProvider(api_key=None)


def test_whitespace_api_key_raises_auth_error():
    with pytest.raises(AuthError):
        OpenTipProvider(api_key="   ")


# ---------------------------------------------------------------------------
# lookup_ip — happy path и ошибки
# ---------------------------------------------------------------------------
@pytest.fixture
def provider():
    client = ApiClient(OPENTIP_BASE_URL, headers={"x-api-key": "test-key"}, retries=0)
    p = OpenTipProvider(api_key="test-key", client=client)
    yield p
    p.close()


def _report(zone: str) -> dict:
    return {
        "Zone": zone,
        "IpGeneralInfo": {
            "Status": "known",
            "CountryCode": "US",
            "HitsCount": 42,
            "Ip": IP,
            "Categories": ["C2", "Malware"],
        },
        "IpWhoIs": {
            "Asn": [{"Number": 64500, "Description": "Demo Cloud C"}],
            "Net": {"Name": "DEMO-NET", "RangeStart": "198.51.100.0", "RangeEnd": "198.51.100.255"},
        },
    }


def _register(mock, payload: dict) -> None:
    mock.get(URL, json=payload, complete_qs=False)


def test_lookup_ip_red(provider):
    with requests_mock.Mocker() as m:
        _register(m, _report("Red"))
        result = provider.lookup_ip(IP)

    assert result["provider"] == "opentip"
    assert result["ip"] == IP
    assert result["verdict"] == "malicious"
    assert result["malicious"] == 1
    assert result["suspicious"] == 0
    assert result["raw"]["Zone"] == "Red"
    assert result["raw"]["IpGeneralInfo"]["CountryCode"] == "US"
    # проверяем, что query-параметр дошёл
    assert m.last_request.qs["request"] == [IP]


def test_lookup_ip_yellow(provider):
    with requests_mock.Mocker() as m:
        _register(m, _report("Yellow"))
        result = provider.lookup_ip(IP)
    assert result["verdict"] == "suspicious"
    assert result["malicious"] == 0
    assert result["suspicious"] == 1


def test_lookup_ip_green(provider):
    with requests_mock.Mocker() as m:
        _register(m, _report("Green"))
        result = provider.lookup_ip(IP)
    assert result["verdict"] == "clean"
    assert result["malicious"] == 0
    assert result["suspicious"] == 0


def test_lookup_ip_grey(provider):
    with requests_mock.Mocker() as m:
        _register(m, _report("Grey"))
        result = provider.lookup_ip(IP)
    assert result["verdict"] == "unknown"
    assert result["malicious"] == 0
    assert result["suspicious"] == 0


def test_lookup_ip_401(provider):
    with requests_mock.Mocker() as m:
        m.get(URL, status_code=401, json={"error": "unauthorized"})
        with pytest.raises(AuthError):
            provider.lookup_ip(IP)


def test_lookup_ip_403_quota_exceeded(provider):
    """OpenTIP отдаёт 403 при превышении квоты — маппим в AuthError."""
    with requests_mock.Mocker() as m:
        m.get(URL, status_code=403, json={"error": "quota exceeded"})
        with pytest.raises(AuthError) as exc:
            provider.lookup_ip(IP)
        assert exc.value.status == 403


def test_lookup_ip_404(provider):
    with requests_mock.Mocker() as m:
        m.get(URL, status_code=404, json={"error": "not found"})
        with pytest.raises(NotFoundError):
            provider.lookup_ip(IP)


def test_lookup_ip_429(provider):
    with requests_mock.Mocker() as m:
        m.get(URL, status_code=429, json={"error": "too many"})
        with pytest.raises(RateLimitError):
            provider.lookup_ip(IP)


def test_lookup_ip_empty_response(provider):
    """Если ответ — пустой объект (без Zone), вердикт unknown, не падаем."""
    with requests_mock.Mocker() as m:
        _register(m, {})
        result = provider.lookup_ip(IP)
    assert result["verdict"] == "unknown"
    assert result["raw"] == {}
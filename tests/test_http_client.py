"""Тесты ApiClient — без сети, через requests_mock."""

import pytest
import requests
import requests_mock
from requests.adapters import HTTPAdapter

from szi_api_client.http_client import (
    ApiClient,
    ApiError,
    AuthError,
    NotFoundError,
    RateLimitError,
)

BASE = "https://api.example.test"
URL = f"{BASE}/v1/resource"


@pytest.fixture
def client():
    with ApiClient(BASE, headers={"x-api-key": "test-key"}, timeout=5, retries=1) as c:
        yield c


def test_get_json_ok(client):
    with requests_mock.Mocker() as m:
        m.get(URL, json={"ok": True})
        assert client.get_json("/v1/resource") == {"ok": True}


def test_headers_sent(client):
    with requests_mock.Mocker() as m:
        m.get(URL, json={})
        client.get_json("/v1/resource")
        assert m.last_request.headers["x-api-key"] == "test-key"


def test_401_raises_auth_error(client):
    with requests_mock.Mocker() as m:
        m.get(URL, status_code=401, json={"error": {"message": "Wrong API key"}})
        with pytest.raises(AuthError) as exc:
            client.get_json("/v1/resource")
        assert exc.value.status == 401
        assert exc.value.body == {"error": {"message": "Wrong API key"}}


def test_403_raises_auth_error(client):
    with requests_mock.Mocker() as m:
        m.get(URL, status_code=403, json={"error": "forbidden"})
        with pytest.raises(AuthError):
            client.get_json("/v1/resource")


def test_404_raises_not_found(client):
    with requests_mock.Mocker() as m:
        m.get(URL, status_code=404, json={"error": "not found"})
        with pytest.raises(NotFoundError) as exc:
            client.get_json("/v1/resource")
        assert exc.value.status == 404


def test_429_raises_rate_limit_error(client):
    """429 → RateLimitError.

    Количество повторов здесь не проверяем: requests_mock подменяет
    HTTPAdapter.send() и обходит urllib3.Retry. Конфигурация Retry
    проверяется отдельным структурным тестом ниже.
    """
    with requests_mock.Mocker() as m:
        m.get(URL, status_code=429, json={"error": "too many"})
        with pytest.raises(RateLimitError) as exc:
            client.get_json("/v1/resource")
        assert exc.value.status == 429


def test_retry_adapter_is_configured_for_safe_methods():
    """Retry: 429/5xx, только GET/HEAD/OPTIONS — POST и DELETE не повторяются."""
    c = ApiClient(BASE, retries=3)
    try:
        adapter = c._session.get_adapter(f"{BASE}/")
        assert isinstance(adapter, HTTPAdapter)
        retry = adapter.max_retries

        assert retry.total == 3
        assert 429 in retry.status_forcelist
        assert 500 in retry.status_forcelist
        assert 503 in retry.status_forcelist

        # КРИТИЧНО: allowed_methods не должен быть None —
        # None означает "ретраить все методы", включая POST/DELETE.
        allowed = retry.allowed_methods
        assert allowed is not None, (
            "allowed_methods=None разрешает ретраить POST/DELETE — это небезопасно"
        )
        allowed_set = set(allowed)
        assert {"GET", "HEAD", "OPTIONS"} <= allowed_set
        assert "POST" not in allowed_set
        assert "DELETE" not in allowed_set
    finally:
        c.close()


def test_500_is_retried_then_raises_api_error(client):
    with requests_mock.Mocker() as m:
        m.get(URL, status_code=500, text="boom")
        with pytest.raises(ApiError) as exc:
            client.get_json("/v1/resource")
        assert exc.value.status == 500


def test_non_json_response_raises_api_error(client):
    with requests_mock.Mocker() as m:
        m.get(URL, status_code=200, text="<html>not json</html>")
        with pytest.raises(ApiError, match="не JSON"):
            client.get_json("/v1/resource")


def test_timeout_raises_api_error(client):
    with requests_mock.Mocker() as m:
        m.get(URL, exc=requests.exceptions.Timeout)
        with pytest.raises(ApiError, match="Таймаут"):
            client.get_json("/v1/resource")


def test_request_exception_raises_api_error(client):
    with requests_mock.Mocker() as m:
        m.get(URL, exc=requests.exceptions.ConnectionError("boom"))
        with pytest.raises(ApiError, match="Сетевая ошибка"):
            client.get_json("/v1/resource")


def test_trailing_slash_in_base_url():
    # base_url с / на конце — не должен ломать склейку пути
    with (
        ApiClient(f"{BASE}/", headers={}, timeout=5, retries=0) as c,
        requests_mock.Mocker() as m,
    ):
        m.get(URL, json={"ok": 1})
        assert c.get_json("/v1/resource") == {"ok": 1}
"""Тесты mock-провайдера — без сети, читает фикстуры из репо."""

from pathlib import Path

import pytest

from szi_api_client.http_client import NotFoundError
from szi_api_client.providers.base import Provider
from szi_api_client.providers.mock import MockProvider

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "mock_ip"


@pytest.fixture
def provider():
    return MockProvider(fixtures_dir=FIXTURES_DIR)


def test_mock_provider_satisfies_protocol(provider):
    assert isinstance(provider, Provider)
    assert provider.name == "mock"


def test_known_ip_returns_normalized_result(provider):
    result = provider.lookup_ip("198.51.100.99")
    assert result["provider"] == "mock"
    assert result["ip"] == "198.51.100.99"
    assert result["malicious"] == 12
    assert result["suspicious"] == 3
    assert result["verdict"] == "malicious"
    assert "raw" in result
    assert result["raw"]["country"] == "US"


def test_clean_ip(provider):
    result = provider.lookup_ip("203.0.113.10")
    assert result["malicious"] == 0
    assert result["verdict"] == "clean"


def test_unknown_ip_raises_not_found(provider):
    with pytest.raises(NotFoundError) as exc:
        provider.lookup_ip("10.0.0.1")
    assert exc.value.status == 404


def test_broken_fixture_raises_not_found(tmp_path):
    # битый JSON — должен превратиться в NotFoundError, а не в ValueError наружу
    (tmp_path / "1.2.3.4.json").write_text("{not a valid json", encoding="utf-8")
    p = MockProvider(fixtures_dir=tmp_path)
    with pytest.raises(NotFoundError, match="битая фикстура"):
        p.lookup_ip("1.2.3.4")


def test_fixture_without_optional_fields_is_normalized(tmp_path):
    # минимальная фикстура — только raw
    (tmp_path / "5.6.7.8.json").write_text('{"raw": {"hello": "world"}}', encoding="utf-8")
    p = MockProvider(fixtures_dir=tmp_path)
    result = p.lookup_ip("5.6.7.8")
    assert result["provider"] == "mock"
    assert result["ip"] == "5.6.7.8"
    assert result["raw"] == {"hello": "world"}


def test_default_fixtures_dir_points_to_repo_root():
    """DEFAULT_FIXTURES_DIR привязан к корню репо, а не к cwd."""
    p = MockProvider()
    assert p.fixtures_dir.name == "mock_ip"
    assert p.fixtures_dir.parent.name == "fixtures"
    # это абсолютный путь и он существует
    assert p.fixtures_dir.is_absolute()
    assert p.fixtures_dir.is_dir()
"""Тесты config.py — без сети, только окружение."""

from dataclasses import FrozenInstanceError

import pytest

from szi_api_client.config import (
    DEFAULT_LOG_LEVEL,
    DEFAULT_RETRIES,
    DEFAULT_TIMEOUT_SEC,
    Settings,
    load_settings,
)

CLEAN_ENV_VARS = [
    "VT_API_KEY",
    "OPENTIP_API_KEY",
    "SZI_TIMEOUT",
    "SZI_RETRIES",
    "SZI_LOG_LEVEL",
]


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    """Чистое окружение перед каждым тестом + изоляция от реального .env."""
    for name in CLEAN_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    # Указываем на несуществующий файл, чтобы load_dotenv(override=False) не подхватил
    # пользовательский .env в корне проекта.
    monkeypatch.setattr(
        "szi_api_client.config.load_dotenv",
        lambda *a, **kw: False,
    )


def test_defaults_when_env_empty():
    s = load_settings()
    assert s.vt_api_key is None
    assert s.opentip_api_key is None
    assert s.timeout == DEFAULT_TIMEOUT_SEC
    assert s.retries == DEFAULT_RETRIES
    assert s.log_level == DEFAULT_LOG_LEVEL


def test_reads_keys_from_env(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "vt-secret")
    monkeypatch.setenv("OPENTIP_API_KEY", "opentip-secret")
    s = load_settings()
    assert s.vt_api_key == "vt-secret"
    assert s.opentip_api_key == "opentip-secret"


def test_empty_string_key_becomes_none(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "   ")
    monkeypatch.setenv("OPENTIP_API_KEY", "")
    s = load_settings()
    assert s.vt_api_key is None
    assert s.opentip_api_key is None


def test_reads_numeric_settings(monkeypatch):
    monkeypatch.setenv("SZI_TIMEOUT", "30")
    monkeypatch.setenv("SZI_RETRIES", "5")
    monkeypatch.setenv("SZI_LOG_LEVEL", "debug")
    s = load_settings()
    assert s.timeout == 30
    assert s.retries == 5
    assert s.log_level == "DEBUG"


def test_invalid_timeout_raises(monkeypatch):
    monkeypatch.setenv("SZI_TIMEOUT", "0")
    with pytest.raises(ValueError, match="timeout"):
        load_settings()


def test_invalid_retries_raises(monkeypatch):
    monkeypatch.setenv("SZI_RETRIES", "-1")
    with pytest.raises(ValueError, match="retries"):
        load_settings()


def test_non_numeric_timeout_raises(monkeypatch):
    monkeypatch.setenv("SZI_TIMEOUT", "abc")
    with pytest.raises(ValueError, match="SZI_TIMEOUT"):
        load_settings()


def test_invalid_log_level_raises(monkeypatch):
    monkeypatch.setenv("SZI_LOG_LEVEL", "VERBOSE")
    with pytest.raises(ValueError, match="log_level"):
        load_settings()


def test_key_for_provider():
    s = Settings(
        vt_api_key="vt",
        opentip_api_key="ot",
        timeout=10,
        retries=1,
        log_level="INFO",
    )
    assert s.key_for("vt") == "vt"
    assert s.key_for("VT") == "vt"          # регистр не важен
    assert s.key_for("opentip") == "ot"
    assert s.key_for("mock") is None        # mock-провайдеру ключ не нужен


def test_settings_is_immutable():
    s = Settings(
        vt_api_key=None, opentip_api_key=None,
        timeout=10, retries=1, log_level="INFO",
    )
    with pytest.raises(FrozenInstanceError):
        s.timeout = 999  # type: ignore[misc]
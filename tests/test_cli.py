"""Тесты CLI — без сети (mock), без реальных ключей."""

import json
from typing import Any  # ← в шапку файла

import pytest

from szi_api_client.cli import (
    build_provider,
    choose_ip,
    choose_provider,
    lookup_with_fallback,
    main,
    parse_args,
)
from szi_api_client.config import Settings
from szi_api_client.http_client import AuthError, NotFoundError
from szi_api_client.providers.mock import MockProvider
from szi_api_client.providers.opentip import OpenTipProvider
from szi_api_client.providers.vt import VirusTotalProvider

KNOWN_MALICIOUS_IP = "198.51.100.99"

def _settings(**overrides: Any) -> Settings:
    # dict[str, Any]: значения разнотипные, поэтому не даём Pylance
    # вывести слишком узкий union.
    base: dict[str, Any] = {
        "vt_api_key": None,
        "opentip_api_key": None,
        "timeout": 10,
        "retries": 1,
        "log_level": "WARNING",
    }
    base.update(overrides)
    return Settings(**base)


# ---------------------------------------------------------------------------
# parse_args
# ---------------------------------------------------------------------------
def test_parse_args_both():
    ns = parse_args(["--provider", "vt", "--ip", "8.8.8.8"])
    assert ns.provider == "vt"
    assert ns.ip == "8.8.8.8"


def test_parse_args_none():
    ns = parse_args([])
    assert ns.provider is None
    assert ns.ip is None


def test_parse_args_invalid_ip():
    with pytest.raises(SystemExit):
        parse_args(["--ip", "not-an-ip"])


def test_parse_args_invalid_provider():
    with pytest.raises(SystemExit):
        parse_args(["--provider", "unknown", "--ip", "8.8.8.8"])


# ---------------------------------------------------------------------------
# choose_provider (меню)
# ---------------------------------------------------------------------------
def _inputs(*values):
    it = iter(values)
    return lambda prompt: next(it)


def test_choose_provider_first_option():
    assert choose_provider(input_fn=_inputs("1")) == "vt"


def test_choose_provider_second_option():
    assert choose_provider(input_fn=_inputs("2")) == "opentip"


def test_choose_provider_third_option():
    assert choose_provider(input_fn=_inputs("3")) == "mock"


def test_choose_provider_retries_on_invalid_then_succeeds():
    # "abc" → ошибка, "0" → ошибка, "3" → ok
    assert choose_provider(input_fn=_inputs("abc", "0", "3")) == "mock"


def test_choose_provider_falls_back_to_mock_after_too_many_attempts():
    # 3 попытки — все невалидны → mock
    assert choose_provider(input_fn=_inputs("x", "y", "z")) == "mock"


# ---------------------------------------------------------------------------
# choose_ip
# ---------------------------------------------------------------------------
def test_choose_ip_valid():
    assert choose_ip(input_fn=_inputs("8.8.8.8")) == "8.8.8.8"


def test_choose_ip_retries_until_valid():
    assert choose_ip(input_fn=_inputs("bad", "1.2.3", "8.8.8.8")) == "8.8.8.8"


def test_choose_ip_raises_after_too_many_attempts():
    with pytest.raises(ValueError, match="IP"):
        choose_ip(input_fn=_inputs("a", "b", "c"))


# ---------------------------------------------------------------------------
# build_provider
# ---------------------------------------------------------------------------
def test_build_provider_mock():
    assert isinstance(build_provider("mock", _settings()), MockProvider)


def test_build_provider_vt():
    p = build_provider("vt", _settings(vt_api_key="k"))
    try:
        assert isinstance(p, VirusTotalProvider)
    finally:
        p.close()


def test_build_provider_opentip():
    p = build_provider("opentip", _settings(opentip_api_key="k"))
    try:
        assert isinstance(p, OpenTipProvider)
    finally:
        p.close()


def test_build_provider_vt_without_key_raises_auth_error():
    with pytest.raises(AuthError):
        build_provider("vt", _settings(vt_api_key=None))


def test_build_provider_unknown():
    with pytest.raises(ValueError, match="Неизвестный провайдер"):
        build_provider("nope", _settings())


# ---------------------------------------------------------------------------
# lookup_with_fallback
# ---------------------------------------------------------------------------
def test_lookup_mock_returns_result():
    result = lookup_with_fallback("mock", KNOWN_MALICIOUS_IP, _settings())
    assert result["verdict"] == "malicious"


def test_lookup_vt_without_key_falls_back_to_mock():
    """vt без ключа → AuthError на build → fallback на mock."""
    result = lookup_with_fallback("vt", KNOWN_MALICIOUS_IP, _settings(vt_api_key=None))
    assert result["provider"] == "mock"      # вернул mock, не vt
    assert result["verdict"] == "malicious"


def test_lookup_opentip_without_key_falls_back_to_mock():
    result = lookup_with_fallback("opentip", KNOWN_MALICIOUS_IP, _settings(opentip_api_key=None))
    assert result["provider"] == "mock"
    assert result["verdict"] == "malicious"


def test_lookup_mock_failure_propagates(monkeypatch, tmp_path):
    """Если сам mock не может отдать данные — пробрасываем, не «едим»."""
    # подменим DEFAULT_FIXTURES_DIR на пустую папку
    monkeypatch.setattr("szi_api_client.providers.mock.DEFAULT_FIXTURES_DIR", tmp_path)
    # пересоздадим MockProvider без явного fixtures_dir — возьмёт DEFAULT
    import importlib

    from szi_api_client.providers import mock as mock_module
    importlib.reload(mock_module)

    with pytest.raises(NotFoundError):
        lookup_with_fallback("mock", "10.0.0.1", _settings())


# ---------------------------------------------------------------------------
# main (интеграционные сценарии)
# ---------------------------------------------------------------------------
def test_main_mock_cli_success(capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # чтобы .log писался в tmp
    code = main(
        argv=["--provider", "mock", "--ip", KNOWN_MALICIOUS_IP],
        settings=_settings(),
    )
    assert code == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["provider"] == "mock"
    assert data["verdict"] == "malicious"


def test_main_vt_without_key_falls_back_to_mock(capsys, tmp_path, monkeypatch):
    """vt без ключа → exit 0, но результат от mock (fallback сработал)."""
    monkeypatch.chdir(tmp_path)
    code = main(
        argv=["--provider", "vt", "--ip", KNOWN_MALICIOUS_IP],
        settings=_settings(vt_api_key=None),
    )
    assert code == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["provider"] == "mock"


def test_main_interactive_menu_mock(capsys, tmp_path, monkeypatch):
    """Без argv → меню → 3 (mock) → ввод IP → результат."""
    monkeypatch.chdir(tmp_path)
    inputs = _inputs("3", KNOWN_MALICIOUS_IP)
    code = main(argv=[], settings=_settings(), input_fn=inputs)
    assert code == 0

    out = capsys.readouterr().out
    # stdout = меню + JSON. Берём с первого '{' — это начало JSON-ответа.
    json_start = out.index("{")
    data = json.loads(out[json_start:])
    assert data["provider"] == "mock"
    assert data["verdict"] == "malicious"


def test_main_invalid_ip_in_menu_returns_error(capsys, tmp_path, monkeypatch):
    """В меню 3 раза введён невалидный IP → код 2."""
    monkeypatch.chdir(tmp_path)
    inputs = _inputs("3", "bad1", "bad2", "bad3")
    code = main(argv=[], settings=_settings(), input_fn=inputs)
    assert code == 2
    err = capsys.readouterr().err
    assert "IP" in err

def test_main_saves_report_by_default(capsys, tmp_path, monkeypatch):
    """По умолчанию результат сохраняется в outputs/report.json."""
    monkeypatch.chdir(tmp_path)
    code = main(
        argv=["--provider", "mock", "--ip", KNOWN_MALICIOUS_IP],
        settings=_settings(),
    )
    assert code == 0
    report = tmp_path / "outputs" / "report.json"
    assert report.is_file()
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["provider"] == "mock"
    assert data["verdict"] == "malicious"


def test_main_no_output_skips_saving(capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    code = main(
        argv=["--provider", "mock", "--ip", KNOWN_MALICIOUS_IP, "--no-output"],
        settings=_settings(),
    )
    assert code == 0
    assert not (tmp_path / "outputs").exists()


def test_main_custom_output_path(capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    custom = tmp_path / "custom" / "my_report.json"
    code = main(
        argv=[
            "--provider", "mock", "--ip", KNOWN_MALICIOUS_IP,
            "--output", str(custom),
        ],
        settings=_settings(),
    )
    assert code == 0
    assert custom.is_file()
    data = json.loads(custom.read_text(encoding="utf-8"))
    assert data["verdict"] == "malicious"
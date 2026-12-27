"""CLI для szi_api_client: выбор провайдера, lookup по IP, fallback на mock."""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import sys
from typing import Callable, Optional
from pathlib import Path

from szi_api_client.config import Settings, load_settings
from szi_api_client.http_client import ApiError, AuthError, RateLimitError
from szi_api_client.providers.base import LookupResult, Provider
from szi_api_client.providers.mock import MockProvider
from szi_api_client.providers.opentip import OpenTipProvider
from szi_api_client.providers.vt import VirusTotalProvider
from szi_api_client.reporting import (
    DEFAULT_OUTPUT_DIR,
    DEFAULT_OUTPUT_FILE,
    default_output_path,
    save_json,
)

logger = logging.getLogger(__name__)

PROVIDER_NAMES = ("vt", "opentip", "mock")
PROVIDERS_MENU = (
    ("vt", "VirusTotal (интернет, нужен VT_API_KEY)"),
    ("opentip", "Kaspersky OpenTIP (интернет, нужен OPENTIP_API_KEY)"),
    ("mock", "Mock (локальные фикстуры, без сети)"),
)

LOG_FILE = "szi_api_client.log"
MAX_MENU_ATTEMPTS = 3


# ---------------------------------------------------------------------------
# Логирование
# ---------------------------------------------------------------------------
def setup_logging(level: str, log_file: str = LOG_FILE) -> None:
    """Настроить root-logger: файл (DEBUG+) + stderr (WARNING+)."""
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))

    # чтобы повторные вызовы (в тестах) не плодили хендлеры
    for h in list(root.handlers):
        root.removeHandler(h)

    formatter = logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(formatter)

    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setLevel(logging.WARNING)
    stderr_handler.setFormatter(formatter)

    root.addHandler(file_handler)
    root.addHandler(stderr_handler)


# ---------------------------------------------------------------------------
# argparse
# ---------------------------------------------------------------------------
def _validate_ip(value: str) -> str:
    try:
        ipaddress.ip_address(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Некорректный IP-адрес: {value}") from exc
    return value


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="szi-api-client",
        description=(
            "Обращение к API СЗИ (VirusTotal, Kaspersky OpenTIP) "
            "или к локальным mock-данным. Результат — JSON в stdout."
        ),
    )
    parser.add_argument(
        "--provider",
        choices=PROVIDER_NAMES,
        help="Провайдер. Если не указан — будет предложено меню.",
    )
    parser.add_argument(
        "--ip",
        type=_validate_ip,
        help="IP-адрес для lookup. Если не указан — будет запрошен ввод.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help=(
            f"Куда сохранить JSON-результат. "
            f"По умолчанию: {DEFAULT_OUTPUT_DIR / DEFAULT_OUTPUT_FILE}"
        ),
    )
    parser.add_argument(
        "--no-output",
        action="store_true",
        help="Не сохранять результат в файл (только вывод в stdout).",
    )
    return parser.parse_args(argv)


# ---------------------------------------------------------------------------
# Меню (интерактивный режим)
# ---------------------------------------------------------------------------
def choose_provider(input_fn: Callable[[str], str] = input) -> str:
    """Спросить у пользователя провайдера через меню. Вернуть имя провайдера."""
    print("Выберите провайдера:")
    for i, (name, description) in enumerate(PROVIDERS_MENU, start=1):
        print(f"  {i}. {name} — {description}")

    for _ in range(MAX_MENU_ATTEMPTS):
        raw = input_fn(f"Введите номер [1-{len(PROVIDERS_MENU)}]: ").strip()
        try:
            index = int(raw) - 1
            if 0 <= index < len(PROVIDERS_MENU):
                return PROVIDERS_MENU[index][0]
        except ValueError:
            pass
        print(f"  Некорректный ввод: {raw!r}. Повторите.")

    logger.warning("Не удалось выбрать провайдера за %s попыток — используем mock", MAX_MENU_ATTEMPTS)
    return "mock"


def choose_ip(input_fn: Callable[[str], str] = input) -> str:
    """Спросить IP-адрес. Валидация — через ipaddress."""
    for _ in range(MAX_MENU_ATTEMPTS):
        raw = input_fn("Введите IP-адрес: ").strip()
        try:
            ipaddress.ip_address(raw)
            return raw
        except ValueError:
            print(f"  Некорректный IP-адрес: {raw!r}. Повторите.")

    # без валидного IP продолжать бессмысленно — пусть упадёт с понятной ошибкой
    raise ValueError("Не удалось получить корректный IP-адрес")


# ---------------------------------------------------------------------------
# Фабрика провайдеров и fallback
# ---------------------------------------------------------------------------
def build_provider(name: str, settings: Settings) -> Provider:
    """Создать провайдер по имени.

    Raises:
        ValueError: неизвестное имя.
        AuthError: у провайдера не задан ключ.
    """
    key = name.lower()
    if key == "mock":
        return MockProvider()
    if key == "vt":
        return VirusTotalProvider(api_key=settings.vt_api_key)
    if key == "opentip":
        return OpenTipProvider(api_key=settings.opentip_api_key)
    raise ValueError(f"Неизвестный провайдер: {name!r}")


def _close_quietly(provider: Provider) -> None:
    close = getattr(provider, "close", None)
    if callable(close):
        close()


def lookup_with_fallback(provider_name: str, ip: str, settings: Settings) -> LookupResult:
    """Lookup с fallback на mock при ошибках реальных API.

    Логика:
      1. Пытаемся построить провайдер (может упасть AuthError — нет ключа).
      2. Если провайдер построен — вызываем lookup_ip.
      3. Любая AuthError/RateLimitError/ApiError → WARNING + fallback на mock.
      4. Для самого mock fallback не применяется (это последний рубеж).

    Raises:
        Exception: если сам mock не смог отдать результат (например, нет фикстуры).
    """
    name = provider_name.lower()

    try:
        provider = build_provider(name, settings)
    except AuthError as exc:
        logger.warning("Провайдер %s недоступен: %s", name, exc)
        if name == "mock":
            raise
        logger.info("Fallback: переходим на mock")
        return MockProvider().lookup_ip(ip)

    try:
        return provider.lookup_ip(ip)
    except (AuthError, RateLimitError, ApiError) as exc:
        logger.warning("Провайдер %s вернул ошибку: %s", name, exc)
        if name == "mock":
            raise
        logger.info("Fallback: переходим на mock")
        return MockProvider().lookup_ip(ip)
    finally:
        _close_quietly(provider)


# ---------------------------------------------------------------------------
# Точка входа
# ---------------------------------------------------------------------------
def main(
    argv: Optional[list[str]] = None,
    settings: Optional[Settings] = None,
    input_fn: Callable[[str], str] = input,
) -> int:
    """Точка входа CLI. Возвращает код выхода (0 — успех, 1 — ошибка)."""
    args = parse_args(argv)
    settings = settings or load_settings()
    setup_logging(settings.log_level)

    provider_name = args.provider
    ip = args.ip

    try:
        if not provider_name:
            provider_name = choose_provider(input_fn=input_fn)
        if not ip:
            ip = choose_ip(input_fn=input_fn)
    except (EOFError, KeyboardInterrupt):
        print("\nПрервано пользователем.", file=sys.stderr)
        return 130
    except ValueError as exc:
        print(f"Ошибка ввода: {exc}", file=sys.stderr)
        return 2

    try:
        result = lookup_with_fallback(provider_name, ip, settings)
    except Exception as exc:
        logger.exception("Не удалось получить отчёт")
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1


    print(json.dumps(result, ensure_ascii=False, indent=2))

    if not args.no_output:
        target = args.output or default_output_path()
        try:
            saved = save_json(result, target)
        except OSError as exc:
            logger.error("Не удалось сохранить результат: %s", exc)
            return 1
        print(f"Сохранено: {saved}", file=sys.stderr)

    return 0
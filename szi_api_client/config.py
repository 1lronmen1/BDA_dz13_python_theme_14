"""Загрузка настроек из переменных окружения / .env.

Все секреты (API-ключи) живут ТОЛЬКО в .env или переменных окружения.
В коде — никаких захардкоженных ключей.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Optional

from dotenv import load_dotenv

# --- Значения по умолчанию (не магические числа) ---
DEFAULT_TIMEOUT_SEC = 15
DEFAULT_RETRIES = 3
DEFAULT_LOG_LEVEL = "INFO"

# --- Имена переменных окружения ---
ENV_VT_API_KEY = "VT_API_KEY"
ENV_OPENTIP_API_KEY = "OPENTIP_API_KEY"
ENV_TIMEOUT = "SZI_TIMEOUT"
ENV_RETRIES = "SZI_RETRIES"
ENV_LOG_LEVEL = "SZI_LOG_LEVEL"

VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Settings:
    """Настройки приложения.

    Attributes:
        vt_api_key: ключ VirusTotal (может быть None — тогда VT недоступен).
        opentip_api_key: ключ OpenTIP (может быть None — тогда OpenTIP недоступен).
        timeout: таймаут HTTP-запроса в секундах (> 0).
        retries: число повторов при 429/5xx (>= 0).
        log_level: уровень логирования (DEBUG/INFO/WARNING/ERROR/CRITICAL).
    """

    vt_api_key: Optional[str]
    opentip_api_key: Optional[str]
    timeout: int
    retries: int
    log_level: str

    def __post_init__(self) -> None:
        if self.timeout <= 0:
            raise ValueError(f"timeout должен быть > 0, получено: {self.timeout}")
        if self.retries < 0:
            raise ValueError(f"retries должен быть >= 0, получено: {self.retries}")
        if self.log_level.upper() not in VALID_LOG_LEVELS:
            raise ValueError(
                f"log_level должен быть одним из {sorted(VALID_LOG_LEVELS)}, "
                f"получено: {self.log_level!r}"
            )

    def key_for(self, provider: str) -> Optional[str]:
        """Вернуть ключ для провайдера или None, если он не задан.

        Провайдеры без ключей (например, mock) сюда не ходят.
        """
        mapping = {
            "vt": self.vt_api_key,
            "opentip": self.opentip_api_key,
        }
        return mapping.get(provider.lower())


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} должно быть целым числом, получено: {raw!r}") from exc


def _clean_optional(raw: Optional[str]) -> Optional[str]:
    """Пустая строка в .env (KEY=) → None, чтобы не считать пустой ключ валидным."""
    if raw is None:
        return None
    value = raw.strip()
    return value or None


def load_settings(env_file: Optional[str] = None) -> Settings:
    """Прочитать настройки из окружения (и, опционально, из .env-файла).

    Args:
        env_file: путь к .env. Если None — используется поиск по умолчанию
                  (``.env`` в текущей директории и выше).
    """
    load_dotenv(dotenv_path=env_file, override=False)

    settings = Settings(
        vt_api_key=_clean_optional(os.environ.get(ENV_VT_API_KEY)),
        opentip_api_key=_clean_optional(os.environ.get(ENV_OPENTIP_API_KEY)),
        timeout=_env_int(ENV_TIMEOUT, DEFAULT_TIMEOUT_SEC),
        retries=_env_int(ENV_RETRIES, DEFAULT_RETRIES),
        log_level=os.environ.get(ENV_LOG_LEVEL, DEFAULT_LOG_LEVEL).upper(),
    )
    logger.debug("Настройки загружены: %s", settings)
    return settings
"""Kaspersky OpenTIP API — провайдер для lookup по IP.

Документация: https://opentip.kaspersky.com/Help/Doc_data/IPLookupAPI.htm
Авторизация: заголовок ``x-api-key``.
Endpoint:     GET /api/v1/search/ip?request={ip}
"""

from __future__ import annotations

import logging
from typing import Optional

from szi_api_client.http_client import ApiClient, ApiError, AuthError
from szi_api_client.providers.base import LookupResult

logger = logging.getLogger(__name__)

OPENTIP_BASE_URL = "https://opentip.kaspersky.com"

#: Маппинг цветовой зоны OpenTIP → нормализованный вердикт.
#: Источник: документация IPLookupAPI (Zone: Red/Orange/Yellow/Grey/Green).
ZONE_TO_VERDICT = {
    "red": "malicious",
    "orange": "malicious",
    "yellow": "suspicious",
    "green": "clean",
    "grey": "unknown",
}


def compute_verdict_from_zone(zone: Optional[str]) -> str:
    """Нормализовать вердикт по цветовой зоне OpenTIP.

    >>> compute_verdict_from_zone("Red")
    'malicious'
    >>> compute_verdict_from_zone("Yellow")
    'suspicious'
    >>> compute_verdict_from_zone("Green")
    'clean'
    >>> compute_verdict_from_zone("Grey")
    'unknown'
    >>> compute_verdict_from_zone(None)
    'unknown'
    """
    if not zone:
        return "unknown"
    return ZONE_TO_VERDICT.get(zone.strip().lower(), "unknown")


def _zone_to_counts(verdict: str) -> tuple[int, int]:
    """Условные числа malicious/suspicious для совместимости с LookupResult.

    У OpenTIP нет числовых детектов, как у VT. Чтобы результат оставался
    сравнимым, выставляем 0/1 по вердикту.
    """
    if verdict == "malicious":
        return 1, 0
    if verdict == "suspicious":
        return 0, 1
    return 0, 0


class OpenTipProvider:
    """Провайдер Kaspersky OpenTIP.

    Args:
        api_key: токен OpenTIP (обязателен). Пустая строка / None → AuthError.
        client: готовый ApiClient (для тестов). Если None — создаётся сам
                с базовым URL OpenTIP и заголовком ``x-api-key``.

    Raises:
        AuthError: если ключ не задан.
    """

    name = "opentip"

    def __init__(self, api_key: Optional[str], client: Optional[ApiClient] = None) -> None:
        if not api_key or not api_key.strip():
            raise AuthError(
                "OPENTIP_API_KEY не задан — провайдер opentip недоступен",
                status=401,
                body={"error": "OPENTIP_API_KEY is missing"},
            )
        self._client = client or ApiClient(
            base_url=OPENTIP_BASE_URL,
            headers={"x-api-key": api_key.strip()},
        )

    def __enter__(self) -> "OpenTipProvider":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def lookup_ip(self, ip: str) -> LookupResult:
        """Получить отчёт по IP из OpenTIP.

        Raises:
            AuthError: ключ отклонён (401) или превышена квота (403).
            NotFoundError: IP не найден (404).
            RateLimitError: превышен лимит (429).
            ApiError: прочие ошибки сети/API.
        """
        report = self._client.get_json(
            "/api/v1/search/ip",
            params={"request": ip},
        )

        zone = report.get("Zone") if isinstance(report, dict) else None
        verdict = compute_verdict_from_zone(zone)
        malicious, suspicious = _zone_to_counts(verdict)

        return {
            "provider": self.name,
            "ip": ip,
            "malicious": malicious,
            "suspicious": suspicious,
            "verdict": verdict,
            "raw": report,
        }
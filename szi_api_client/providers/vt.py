"""VirusTotal API v3 — провайдер для lookup по IP.

Документация: https://docs.virustotal.com/reference/ip-info
Авторизация: заголовок ``x-apikey``.
"""

from __future__ import annotations

import logging
from typing import Optional

from szi_api_client.http_client import ApiClient, ApiError, AuthError
from szi_api_client.providers.base import LookupResult

logger = logging.getLogger(__name__)

VT_BASE_URL = "https://www.virustotal.com"

#: Порог, с которого считаем IP "malicious".
#: Согласовано с фикстурами mock-провайдера (см. fixtures/mock_ip/*.json).
MALICIOUS_THRESHOLD = 5


def compute_verdict(malicious: int, suspicious: int) -> str:
    """Нормализовать вердикт по числам детектов.

    >>> compute_verdict(12, 3)
    'malicious'
    >>> compute_verdict(3, 1)
    'suspicious'
    >>> compute_verdict(0, 0)
    'clean'
    """
    if malicious >= MALICIOUS_THRESHOLD:
        return "malicious"
    if malicious > 0 or suspicious > 0:
        return "suspicious"
    return "clean"


class VirusTotalProvider:
    """Провайдер VirusTotal API v3.

    Args:
        api_key: ключ VT (обязателен). Пустая строка / None → AuthError.
        client: готовый ApiClient (для тестов). Если None — создаётся сам
                с базовым URL VT и заголовком ``x-apikey``.

    Raises:
        AuthError: если ключ не задан.
    """

    name = "vt"

    def __init__(self, api_key: Optional[str], client: Optional[ApiClient] = None) -> None:
        if not api_key or not api_key.strip():
            raise AuthError(
                "VT_API_KEY не задан — провайдер vt недоступен",
                status=401,
                body={"error": "VT_API_KEY is missing"},
            )
        self._client = client or ApiClient(
            base_url=VT_BASE_URL,
            headers={"x-apikey": api_key.strip()},
        )

    # -- контекстный менеджер: закрывает клиент, если он наш --
    def __enter__(self) -> "VirusTotalProvider":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def lookup_ip(self, ip: str) -> LookupResult:
        """Получить отчёт по IP + комментарии сообщества.

        Raises:
            AuthError: ключ отклонён (401/403).
            NotFoundError: IP не найден у VT (404).
            RateLimitError: превышен лимит (429 после всех повторов).
            ApiError: прочие ошибки сети/API.
        """
        report = self._client.get_json(f"/api/v3/ip_addresses/{ip}")

        try:
            comments_response = self._client.get_json(
                f"/api/v3/ip_addresses/{ip}/comments"
            )
            comments = [
                c.get("attributes", {}).get("text", "")
                for c in comments_response.get("data", [])
            ]
        except ApiError as exc:
            # Комментарии — не критичны для вердикта. Логируем и продолжаем.
            logger.warning("VT: не удалось получить комментарии для %s: %s", ip, exc)
            comments = []

        try:
            attributes = report["data"]["attributes"]
            stats = attributes["last_analysis_stats"]
            malicious = int(stats["malicious"])
            suspicious = int(stats["suspicious"])
        except (KeyError, TypeError, ValueError) as exc:
            logger.error("VT: неожиданная структура ответа для %s: %s", ip, exc)
            raise ApiError(
                f"VT: не удалось разобрать ответ для {ip}",
                status=200,
                body=report,
            ) from exc

        verdict = compute_verdict(malicious, suspicious)

        return {
            "provider": self.name,
            "ip": ip,
            "malicious": malicious,
            "suspicious": suspicious,
            "verdict": verdict,
            "raw": {
                "report": report,
                "comments": comments,
            },
        }
"""HTTP-клиент для провайдеров: Session, Retry, timeout, единая обработка ошибок.

Провайдеры (VT, OpenTIP, mock) не работают с ``requests`` напрямую — они
вызывают ``ApiClient.get_json(path)``. Это даёт:

* единый таймаут;
* единые повторы при 429/5xx (только для безопасных методов);
* единый маппинг кодов ответа → доменные исключения;
* единое логирование без утечки секретов.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Mapping
from typing import Any, Self

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logger = logging.getLogger(__name__)

# --- HTTP-коды, которые мы различаем ---
HTTP_TOO_MANY_REQUESTS = 429
HTTP_UNAUTHORIZED = 401
HTTP_FORBIDDEN = 403
HTTP_NOT_FOUND = 404

# --- Какие методы безопасно повторять (идемпотентные) ---
RETRYABLE_METHODS = ("GET", "HEAD", "OPTIONS")

# --- Какие коды ретраить ---
RETRY_STATUSES = (429, 500, 502, 503, 504)


# ---------------------------------------------------------------------------
# Доменные исключения
# ---------------------------------------------------------------------------
class ApiError(RuntimeError):
    """Базовая ошибка обращения к API.

    Attributes:
        status: HTTP-код ответа (если был).
        body: тело ответа (если было, обычно dict или str).
    """

    def __init__(self, message: str, status: int | None = None, body: Any = None):
        super().__init__(message)
        self.status = status
        self.body = body


class AuthError(ApiError):
    """401/403 — проблема с ключом или правами."""


class NotFoundError(ApiError):
    """404 — ресурс не найден."""


class RateLimitError(ApiError):
    """429 — превышен лимит (после всех повторов)."""


# ---------------------------------------------------------------------------
# Клиент
# ---------------------------------------------------------------------------
class ApiClient:
    """Клиент с Session, повторами и маппингом ошибок.

    Args:
        base_url: базовый URL API, например ``https://opentip.kaspersky.com``.
        headers: заголовки по умолчанию (в них кладут ключ авторизации).
        timeout: таймаут запроса, секунды.
        retries: число повторов на 429/5xx для безопасных методов.
        backoff_factor: множитель паузы между повторами (urllib3 Retry).
    """

    def __init__(
        self,
        base_url: str,
        headers: Mapping[str, str] | None = None,
        timeout: int = 15,
        retries: int = 3,
        backoff_factor: float = 0.5,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._session = requests.Session()
        if headers:
            self._session.headers.update(dict(headers))

        retry = Retry(
            total=retries,
            backoff_factor=backoff_factor,
            status_forcelist=RETRY_STATUSES,
            allowed_methods=list(RETRYABLE_METHODS),
            respect_retry_after_header=True,
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry)
        self._session.mount("http://", adapter)
        self._session.mount("https://", adapter)

    # -- контекстный менеджер (для with ApiClient(...) as c:) --
    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def close(self) -> None:
        self._session.close()

    # -- основная точка вызова --
    def request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        """Выполнить запрос. Вернуть ``Response`` (уже после raise_for_status)."""
        url = path if path.startswith("http") else f"{self.base_url}/{path.lstrip('/')}"
        kwargs.setdefault("timeout", self.timeout)

        started = time.monotonic()
        try:
            response = self._session.request(method, url, **kwargs)
        except requests.Timeout as exc:
            logger.error("%s %s — таймаут (%s с)", method, url, self.timeout)
            raise ApiError(f"Таймаут запроса к {url}", status=None) from exc
        except requests.RequestException as exc:
            logger.error("%s %s — сетевая ошибка: %s", method, url, exc)
            raise ApiError(f"Сетевая ошибка: {exc}") from exc

        elapsed_ms = int((time.monotonic() - started) * 1000)
        logger.info("%s %s → %s (%s мс)", method, url, response.status_code, elapsed_ms)

        self._raise_for_status(response)
        return response

    def get_json(self, path: str, **kwargs: Any) -> Any:
        """GET-запрос и разбор JSON-ответа."""
        response = self.request("GET", path, **kwargs)
        try:
            return response.json()
        except ValueError as exc:
            logger.error("Ответ не является JSON: %s", path)
            raise ApiError("Ответ API не JSON", status=response.status_code, body=response.text) from exc

    # -- маппинг кодов ответа → доменные исключения --
    @staticmethod
    def _raise_for_status(response: requests.Response) -> None:
        code = response.status_code
        if code < 400:
            return

        body: Any
        try:
            body = response.json()
        except ValueError:
            body = response.text

        if code in (HTTP_UNAUTHORIZED, HTTP_FORBIDDEN):
            raise AuthError(f"Авторизация отклонена ({code})", status=code, body=body)
        if code == HTTP_NOT_FOUND:
            raise NotFoundError(f"Ресурс не найден ({code})", status=code, body=body)
        if code == HTTP_TOO_MANY_REQUESTS:
            raise RateLimitError(f"Превышен лимит запросов ({code})", status=code, body=body)
        raise ApiError(f"Ошибка API: {code}", status=code, body=body)
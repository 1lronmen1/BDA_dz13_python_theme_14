"""Mock-провайдер: читает фикстуры из fixtures/mock_ip/<ip>.json."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Optional

from szi_api_client.http_client import NotFoundError
from szi_api_client.providers.base import LookupResult

logger = logging.getLogger(__name__)

#: Путь к фикстурам считаем от корня репозитория (на 2 уровня выше этого файла),
#: а не от cwd — чтобы mock работал при запуске из любой директории.
#: szi_api_client/providers/mock.py → parents[2] = корень репо.
DEFAULT_FIXTURES_DIR = Path(__file__).resolve().parents[2] / "fixtures" / "mock_ip"


class MockProvider:
    """Провайдер-заглушка, читающий локальные JSON-файлы."""

    name = "mock"

    # -- ресурсов нет, но контракт Provider требует close() --
    def close(self) -> None:
        return None

    def __enter__(self) -> "MockProvider":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def __init__(self, fixtures_dir: Optional[Path] = None) -> None:
        self.fixtures_dir = Path(fixtures_dir) if fixtures_dir else DEFAULT_FIXTURES_DIR

    def lookup_ip(self, ip: str) -> LookupResult:
        path = self.fixtures_dir / f"{ip}.json"
        logger.debug("mock: читаем %s", path)
        if not path.is_file():
            raise NotFoundError(
                f"mock: нет фикстуры для {ip} ({path})",
                status=404,
                body={"error": f"no fixture for {ip}"},
            )
        try:
            with path.open("r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError) as exc:
            logger.error("mock: не удалось прочитать %s: %s", path, exc)
            raise NotFoundError(
                f"mock: битая фикстура {path}",
                status=404,
                body={"error": str(exc)},
            ) from exc

        # Гарантируем ПОЛНЫЙ набор полей LookupResult — даже если фикстура
        # минимальна. Если в фикстуре нет вердикта — считаем "unknown"
        # (а не "clean": мы не знаем, а не «точно чисто»).
        data.setdefault("provider", "mock")
        data.setdefault("ip", ip)
        data.setdefault("malicious", 0)
        data.setdefault("suspicious", 0)
        data.setdefault("verdict", "unknown")
        data.setdefault("raw", data)
        return data  # type: ignore[return-value]
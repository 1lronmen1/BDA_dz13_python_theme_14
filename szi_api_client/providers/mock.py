"""Mock-провайдер: читает фикстуры из fixtures/mock_ip/<ip>.json."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Optional

from szi_api_client.http_client import NotFoundError
from szi_api_client.providers.base import LookupResult

logger = logging.getLogger(__name__)

DEFAULT_FIXTURES_DIR = Path("fixtures") / "mock_ip"


class MockProvider:
    """Провайдер-заглушка, читающий локальные JSON-файлы."""

    name = "mock"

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

        data.setdefault("provider", "mock")
        data.setdefault("ip", ip)
        data.setdefault("raw", data)
        return data  # type: ignore[return-value]
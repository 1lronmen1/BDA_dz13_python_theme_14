"""Сохранение результатов lookup в JSON-файл."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

DEFAULT_OUTPUT_DIR = Path("outputs")
DEFAULT_OUTPUT_FILE = "report.json"


def default_output_path(output_dir: Optional[Path] = None) -> Path:
    """Путь по умолчанию: ``outputs/report.json`` (или <output_dir>/report.json)."""
    base = Path(output_dir) if output_dir else DEFAULT_OUTPUT_DIR
    return base / DEFAULT_OUTPUT_FILE


def save_json(result: Any, path: Path) -> Path:
    """Атомарно сохранить результат в JSON-файл.

    Создаёт родительские папки. Пишет во временный файл и подменяет
    целевой через ``Path.replace`` — при сбое целевой файл не останется
    наполовину записанным.

    Args:
        result: сериализуемый объект (dict/list/…).
        path: куда сохранить.

    Returns:
        Итоговый путь (тот же, что передан, но как ``Path``).

    Raises:
        OSError: если запись не удалась (диск, права, путь занят).
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    tmp = path.with_suffix(path.suffix + ".tmp")
    try:
        with tmp.open("w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        tmp.replace(path)
    except OSError as exc:
        logger.error("Не удалось сохранить %s: %s", path, exc)
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    logger.info("Результат сохранён: %s", path)
    return path
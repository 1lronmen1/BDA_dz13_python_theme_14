"""Протокол провайдера и общие типы."""

from __future__ import annotations

from typing import Any, Protocol, TypedDict, runtime_checkable


class LookupResult(TypedDict, total=False):
    """Нормализованный результат lookup по IP."""
    provider: str
    ip: str
    malicious: int
    suspicious: int
    verdict: str
    raw: Any


@runtime_checkable
class Provider(Protocol):
    """Интерфейс провайдера: name + lookup_ip(ip) -> LookupResult."""

    name: str

    def lookup_ip(self, ip: str) -> LookupResult:
        """Вернуть нормализованный отчёт по IP."""
        ...
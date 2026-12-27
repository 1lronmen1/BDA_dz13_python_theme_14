"""Протокол провайдера и общие типы."""

from __future__ import annotations

from typing import Any, Protocol, TypedDict, runtime_checkable


class LookupResult(TypedDict):
    """Нормализованный результат lookup по IP.

    Все ключи обязательны: каждый провайдер (vt / opentip / mock)
    гарантированно их возвращает. Если провайдер не может посчитать
    ``malicious``/``suspicious`` — возвращает 0 и вердикт ``"unknown"``.

    Attributes:
        provider: имя провайдера ("vt" | "opentip" | "mock").
        ip: проверяемый IP.
        malicious: число «зловредных» детектов (0, если неизвестно).
        suspicious: число «подозрительных» детектов (0, если неизвестно).
        verdict: "clean" | "suspicious" | "malicious" | "unknown".
        raw: сырой ответ провайдера (как есть).
    """

    provider: str
    ip: str
    malicious: int
    suspicious: int
    verdict: str
    raw: Any


@runtime_checkable
class Provider(Protocol):
    """Интерфейс провайдера.

    Атрибут:
        name: короткое имя ("vt" / "opentip" / "mock").

    Методы:
        lookup_ip: нормализованный отчёт по IP.
        close: освободить ресурсы (Session и т.п.). У mock — no-op.
    """

    name: str

    def lookup_ip(self, ip: str) -> LookupResult:
        """Вернуть нормализованный отчёт по IP."""
        ...

    def close(self) -> None:
        """Освободить ресурсы. Для провайдеров без состояния — no-op."""
        ...
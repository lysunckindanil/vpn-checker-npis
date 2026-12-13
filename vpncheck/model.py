"""Shared contract. Check implementations have no dependency on Tk."""
from dataclasses import dataclass
from enum import Enum
from typing import Protocol, TypeVar


class State(Enum):
    OK = "Пройдено"
    LEAK = "Признаки утечки"
    UNKNOWN = "Нет данных"
    READY = "Готово"
    LIMITED = "Частично"
    ERROR = "Недоступно"
    CONTACT = "Контакт найден"


@dataclass(frozen=True)
class Result:
    state: State
    note: str
    values: tuple[str, ...] = ()


Reading = TypeVar("Reading")


class Check(Protocol[Reading]):
    key: str
    title: str
    description: str
    help_sections: tuple[tuple[str, str], ...]
    service: str

    def measure(self, count: int) -> Reading: ...
    def evaluate(self, baseline: Reading | None, current: Reading) -> Result: ...
    def health(self) -> Result: ...

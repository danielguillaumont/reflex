"""Record and replay of API responses.

A fixture is a ``responses.json`` file: a list of calls with their parameters and either a
response or an error. Replay matches on (provider, account, region, service, op, params)
exactly, so a test fails loudly when code asks for something the fixture never recorded.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from reflex_responder.ledger import canonical

RESPONSES_FILE = "responses.json"


class CallError(RuntimeError):
    """A provider API returned an error. Replays reproduce the same error."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.message = message


class ReplayMiss(LookupError):
    """Replay was asked for a call the fixture doesn't contain."""


def call_key(
    provider: str, account: str | None, region: str | None, service: str, op: str, params: Any
) -> str:
    return canonical([provider, account, region, service, op, params])


@dataclass
class Recorded:
    provider: str
    account: str | None
    region: str | None
    service: str
    op: str
    params: Any
    response: Any = None
    error: dict[str, str] | None = None

    def key(self) -> str:
        return call_key(
            self.provider, self.account, self.region, self.service, self.op, self.params
        )


@dataclass
class ResponseStore:
    calls: list[Recorded] = field(default_factory=list)
    _index: dict[str, Recorded] | None = field(default=None, repr=False, compare=False)

    @classmethod
    def load(cls, folder: Path) -> ResponseStore:
        raw = json.loads((folder / RESPONSES_FILE).read_text(encoding="utf-8"))
        return cls([Recorded(**item) for item in raw])

    def save(self, folder: Path) -> Path:
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / RESPONSES_FILE
        data = [r.__dict__ for r in self.calls]  # Recorded is a plain dataclass
        path.write_text(
            json.dumps(data, indent=2, default=str, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        return path

    def add(self, rec: Recorded) -> None:
        self.calls.append(rec)
        self._index = None

    def find(self, key: str) -> Recorded:
        if self._index is None:
            self._index = {}
            for rec in self.calls:
                self._index.setdefault(rec.key(), rec)
        try:
            return self._index[key]
        except KeyError:
            raise ReplayMiss(key) from None

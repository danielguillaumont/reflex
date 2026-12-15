"""Hash-chained ledger of every API call Reflex makes during a case.

Each line is JSON with ``prev_hash`` and ``hash``. The hash covers the whole line except
``hash`` itself, in canonical form, so editing, removing or reordering any line breaks the
chain. Parameters and responses are stored as digests only: the ledger proves what was
asked and answered without holding the data (or any secret) itself.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False)


def digest(obj: Any) -> str:
    return hashlib.sha256(canonical(obj).encode()).hexdigest()


def _line_hash(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return digest(body)


class Ledger:
    """Append-only, hash-chained JSONL file."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.seq = 0
        self.head = GENESIS
        if path.exists():
            result = verify(path)
            if not result.ok:
                raise ValueError(f"Existing ledger is broken at line {result.first_bad_line}")
            self.seq, self.head = result.count, result.head

    def append(
        self,
        op: str,
        *,
        service: str,
        params: Any = None,
        response: Any = None,
        status: str = "ok",
        mode: str = "live",
        now: datetime | None = None,
    ) -> str:
        self.seq += 1
        entry: dict[str, Any] = {
            "seq": self.seq,
            "time": (now or datetime.now(UTC)).isoformat(),
            "service": service,
            "op": op,
            "mode": mode,
            "status": status,
            "params_digest": digest(params),
            "response_digest": digest(response),
            "prev_hash": self.head,
        }
        entry["hash"] = _line_hash(entry)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(canonical(entry) + "\n")
        self.head = entry["hash"]
        return self.head


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    count: int
    head: str
    first_bad_line: int | None = None
    reason: str | None = None


def verify(path: Path, expect: str | None = None) -> VerifyResult:
    """Check the chain. With ``expect`` (v3.0), also check that a line with that hash is still
    in it: a head written down outside the folder catches someone who rewrote the whole chain,
    which an unkeyed chain alone cannot."""
    result = _chain(path)
    if not result.ok or expect is None:
        return result
    if expect not in _hashes(path):
        return VerifyResult(
            False, result.count, result.head, None, "the expected hash is no longer in the chain"
        )
    return result


def _hashes(path: Path) -> set[str]:
    with path.open(encoding="utf-8") as fh:
        return {json.loads(raw)["hash"] for raw in fh if raw.strip()}


def _chain(path: Path) -> VerifyResult:
    prev = GENESIS
    count = 0
    with path.open(encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, start=1):
            if not raw.strip():
                continue
            try:
                entry = json.loads(raw)
            except json.JSONDecodeError:
                return VerifyResult(False, count, prev, lineno, "not valid JSON")
            if entry.get("prev_hash") != prev:
                return VerifyResult(False, count, prev, lineno, "chain broken (prev_hash)")
            if entry.get("seq") != count + 1:
                return VerifyResult(False, count, prev, lineno, "sequence gap")
            if entry.get("hash") != _line_hash(entry):
                return VerifyResult(False, count, prev, lineno, "line was modified")
            prev = entry["hash"]
            count += 1
    return VerifyResult(True, count, prev)

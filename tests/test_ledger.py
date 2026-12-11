import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from reflex_responder.ledger import GENESIS, Ledger, verify

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)


def _ledger(tmp_path: Path, n: int = 3) -> Path:
    path = tmp_path / "ledger.jsonl"
    led = Ledger(path)
    for i in range(n):
        led.append(f"op{i}", service="iam", params={"i": i}, response={"ok": i}, now=NOW)
    return path


def test_fresh_chain_verifies(tmp_path: Path) -> None:
    path = _ledger(tmp_path)
    result = verify(path)
    assert result.ok
    assert result.count == 3
    assert result.head != GENESIS


def test_ledger_stores_digests_not_data(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    Ledger(path).append("GetUser", service="iam", params={"UserName": "very-private-name"})
    assert "very-private-name" not in path.read_text(encoding="utf-8")


@pytest.mark.parametrize("field", ["op", "service", "params_digest", "time"])
def test_editing_any_field_breaks_the_chain(tmp_path: Path, field: str) -> None:
    path = _ledger(tmp_path)
    lines = path.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[1])
    entry[field] = "tampered"
    lines[1] = json.dumps(entry)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = verify(path)
    assert not result.ok
    assert result.first_bad_line == 2


def test_removing_a_line_breaks_the_chain(tmp_path: Path) -> None:
    path = _ledger(tmp_path)
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
    assert not verify(path).ok


def test_reopening_continues_the_chain(tmp_path: Path) -> None:
    path = _ledger(tmp_path)
    led = Ledger(path)
    assert led.seq == 3
    led.append("op3", service="sts", now=NOW)
    assert verify(path).count == 4


def test_reopening_a_broken_ledger_refuses(tmp_path: Path) -> None:
    path = _ledger(tmp_path)
    path.write_text(path.read_text(encoding="utf-8").replace("op1", "opX"), encoding="utf-8")
    with pytest.raises(ValueError, match="broken"):
        Ledger(path)

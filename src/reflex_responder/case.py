"""Case IDs and case folders."""

from __future__ import annotations

import re
import secrets
from datetime import UTC, datetime
from pathlib import Path

CASE_ID = re.compile(r"^RFX-\d{8}-[0-9a-f]{4}$")
LEDGER_FILE = "ledger.jsonl"


def new_case_id(now: datetime | None = None) -> str:
    when = now or datetime.now(UTC)
    return f"RFX-{when:%Y%m%d}-{secrets.token_hex(2)}"


def resolve_case_dir(value: str, cases_root: Path = Path("cases")) -> Path:
    """Accept a case folder path or a bare case ID under ``cases/``."""
    path = Path(value)
    if path.is_dir():
        return path
    if CASE_ID.match(value) and (cases_root / value).is_dir():
        return cases_root / value
    raise FileNotFoundError(value)

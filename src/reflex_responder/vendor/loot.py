"""Find the credentials in what was taken (BUILD_PLAN 26.2 goal 4, 26.4).

When a vendor's token pulled your support cases, the attacker searched them for keys (Google
names ``AKIA``, passwords and Snowflake tokens). ``reflex vendor loot`` searches them first:
it reads an export of the records the grant could read (CSV, JSON or JSONL, one file per
object, as Salesforce's data export writes them) and reports every credential it finds.

Safety (26.4):
- Every record is attacker text. A matched value lives only in memory, for as long as it takes
  to derive its identity: an AWS key ID (not a secret), a GitHub ``hashed_token``, or a SHA-256
  fingerprint, plus the first and last four characters where intake keeps them. Never for a
  generic password hit.
- Nothing from a record but its ID and the field name is written, and both are defanged.
- ``check_no_secrets`` runs on every file before it is written.

``loot.jsonl`` is read by ``reflex vendor scope --loot`` and by ``reflex sense``/``react
--leaks``, so an AWS key found in a support case can be contained before anyone uses it.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from reflex_responder.intake import (
    LABELS,
    CredentialKind,
    build_ref,
    find_all,
    fingerprint,
    github_hashed_token,
)
from reflex_responder.sanitize import check_no_secrets
from reflex_responder.sense.inputs import AWS_KINDS, GITHUB_KINDS
from reflex_responder.text import defanged, md_text

LOOT_FILE = "loot.jsonl"
SUFFIXES = (".csv", ".json", ".jsonl")
ID_FIELDS = ("Id", "id", "ID", "CaseNumber", "Name")
TIME_FIELDS = ("CreatedDate", "LastModifiedDate", "created_at", "createdDateTime")
# A word that says a secret follows, then the value: a Possible finding, fingerprint only.
_GENERIC = re.compile(
    r"(?i)\b(password|passwd|pwd|passcode|secret|api[_ -]?key|token)\b\s*(?:is|=|:)\s*"
    r"[\"']?([^\s\"'<>,;]{6,128})"
)
_SNOWFLAKE = re.compile(r"(?i)snowflakecomputing\.com")
MAX_PLACES = 5


@dataclass
class Found:
    credential: str
    fingerprint: str
    kind: str
    display: str | None
    grade: str
    label: str
    store: str
    places: list[str] = field(default_factory=list)
    count: int = 0
    first: datetime | None = None


def _derive(kind: CredentialKind, value: str) -> tuple[str, str, str | None]:
    """(credential, fingerprint, display) from a matched value, which goes no further."""
    ref = build_ref(kind, value)
    if kind in AWS_KINDS:
        return value, ref.fingerprint, ref.display  # the key ID is not a secret
    if kind in GITHUB_KINDS:
        return github_hashed_token(value), ref.fingerprint, ref.display
    return ref.fingerprint, ref.fingerprint, ref.display


def _records(path: Path) -> Iterator[dict[str, Any]]:
    text = path.read_text("utf-8-sig")
    if path.suffix == ".csv":
        yield from csv.DictReader(io.StringIO(text))
        return
    if path.suffix == ".jsonl":
        for line in text.splitlines():
            if line.strip():
                row = json.loads(line)
                if isinstance(row, dict):
                    yield row
        return
    data = json.loads(text)
    if isinstance(data, dict):
        data = data.get("records") or (data.get("result") or {}).get("records") or [data]
    for row in data if isinstance(data, list) else []:
        if isinstance(row, dict):
            yield row


def _fields(row: dict[str, Any], prefix: str = "") -> Iterator[tuple[str, str]]:
    for key, value in row.items():
        name = f"{prefix}{key}"
        if isinstance(value, str):
            yield name, value
        elif isinstance(value, dict):
            yield from _fields(value, f"{name}.")
        elif isinstance(value, list):
            for i, item in enumerate(value):
                if isinstance(item, str):
                    yield f"{name}[{i}]", item
                elif isinstance(item, dict):
                    yield from _fields(item, f"{name}[{i}].")


def _time(row: dict[str, Any]) -> datetime | None:
    for f in TIME_FIELDS:
        raw = row.get(f)
        if isinstance(raw, str) and raw:
            try:
                t = datetime.fromisoformat(raw.replace("Z", "+00:00").replace("+0000", "+00:00"))
            except ValueError:
                continue
            return t.astimezone(UTC) if t.tzinfo else t.replace(tzinfo=UTC)
    return None


def scan(export: Path, platform: str) -> dict[str, Any]:
    """Every credential in every record under ``export``."""
    files = sorted(p for p in export.rglob("*") if p.suffix.lower() in SUFFIXES and p.is_file())
    found: dict[str, Found] = {}
    records = 0
    unreadable: list[str] = []
    for path in files:
        obj = path.stem
        store = f"{platform}:{obj}"
        try:
            rows = list(_records(path))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, csv.Error):
            unreadable.append(path.name)
            continue
        for row in rows:
            records += 1
            rid = next((str(row[f]) for f in ID_FIELDS if row.get(f)), f"row {records}")
            when = _time(row)
            for name, text in _fields(row):
                hits: list[tuple[str, str, str | None, str, str]] = []
                for kind, value in find_all(text):
                    cred, fp, display = _derive(kind, value)
                    hits.append((cred, fp, display, kind.value, "confirmed"))
                for m in _GENERIC.finditer(text):
                    value = m.group(2)
                    if find_all(value):
                        continue  # already reported as what it is
                    fp = fingerprint(value)
                    snow = bool(_SNOWFLAKE.search(text))
                    hits.append((fp, fp, None, "snowflake" if snow else "password", "possible"))
                for cred, fp, display, kind_name, grade in hits:
                    f = found.get(cred)
                    if f is None:
                        f = found[cred] = Found(
                            cred, fp, kind_name, display, grade, _label(kind_name), store
                        )
                    f.count += 1
                    place = f"{obj} {rid} ({name})"
                    if len(f.places) < MAX_PLACES and place not in f.places:
                        f.places.append(place)
                    if when and (f.first is None or when < f.first):
                        f.first = when
    gaps = [f"{n}: can't read it, so it wasn't searched" for n in unreadable]
    if not files:
        gaps.append(f"no CSV, JSON or JSONL files under {export.name}: nothing was searched")
    rows_out = sorted(found.values(), key=lambda f: (f.grade != "confirmed", f.kind, f.credential))
    return {
        "schema": 1,
        "kind": "vendor-loot",
        "platform": platform,
        "files": len(files),
        "records": records,
        "gaps": gaps,
        "found": [_row(f) for f in rows_out],
    }


def _label(kind: str) -> str:
    if kind == "password":
        return "a password or secret after a keyword"
    if kind == "snowflake":
        return "a password or secret beside a Snowflake address"
    try:
        return LABELS[CredentialKind(kind)]
    except (ValueError, KeyError):
        return kind


def _row(f: Found) -> dict[str, Any]:
    return {
        "reflex_loot": 1,
        "credential": f.credential,
        "fingerprint": f.fingerprint,
        "kind": f.kind,
        "label": f.label,
        "display": f.display,
        "grade": f.grade,
        "store": defanged(f.store, 120),
        "where": defanged(f.places[0], 200),
        "places": [defanged(p, 200) for p in f.places],
        "count": f.count,
        "found_at": f.first.isoformat() if f.first else None,
    }


def render_md(data: dict[str, Any]) -> str:
    found = data["found"]
    confirmed = [f for f in found if f["grade"] == "confirmed"]
    lines = [
        "# Loot: credentials in what was taken",
        "",
        f"{data['records']} record(s) in {data['files']} file(s) searched. "
        f"{len(confirmed)} credential(s) found, {len(found) - len(confirmed)} possible "
        "password(s). Values are not kept: only what identifies each one.",
        "",
        "Next: `reflex vendor scope --loot <this folder>`, and give `loot.jsonl` to "
        "`reflex sense --leaks` so React can contain AWS keys before anyone uses them.",
        "",
    ]
    if data["gaps"]:
        lines += ["## Gaps", "", *[f"- {md_text(g)}" for g in data["gaps"]], ""]
    lines += [
        "## Found",
        "",
        "| What | Shown as | Grade | Where | Times |",
        "|---|---|---|---|---|",
    ]
    for f in found:
        lines.append(
            f"| {md_text(f['label'])} | {md_text(f['display'] or f['fingerprint'])} "
            f"| {f['grade'].capitalize()} | {md_text('; '.join(f['places']), 300)} | {f['count']} |"
        )
    lines.append("")
    return "\n".join(lines)


def write(data: dict[str, Any], out: Path) -> tuple[Path, Path]:
    out.mkdir(parents=True, exist_ok=True)
    body = "".join(json.dumps(f) + "\n" for f in data["found"])
    md = render_md(data)
    for text, name in ((body, LOOT_FILE), (md, "loot.md")):
        check_no_secrets(text, name)  # 26.4: a loot file must hold no secret
    js, mdp = out / LOOT_FILE, out / "loot.md"
    js.write_text(body, encoding="utf-8", newline="\n")
    mdp.write_text(md, encoding="utf-8", newline="\n")
    return js, mdp

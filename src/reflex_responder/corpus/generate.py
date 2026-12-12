"""``reflex corpus generate``: write one synthetic organisation to a folder."""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from reflex_responder.corpus.attacks import Label, inject
from reflex_responder.corpus.org import build
from reflex_responder.corpus.records import Logs

GENERATOR_VERSION = 2  # bump when archetypes change; results name the version they used
# 2 (v0.5 L2): consumer labels in credentials.json. The log streams are byte-identical to 1.
START = datetime(2026, 11, 2, tzinfo=UTC)  # a Monday
LABELS_FILE = "labels.jsonl"
CREDENTIALS_FILE = "credentials.json"
META_FILE = "corpus.json"


def _dump(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n"


def generate(seed: int, out: Path, *, days: int = 30, start: datetime = START) -> dict[str, Any]:
    """Same seed, days and start give the same bytes. Returns the summary written to
    corpus.json."""
    if days < 14:
        raise ValueError("A corpus needs at least 14 days: attacks land from day 10.")
    rng = random.Random(seed)  # noqa: S311 - reproducible fake data, not a secret
    logs = Logs(seed)
    org = build(rng, logs, start, days)
    attacks = inject(org, rng)

    out.mkdir(parents=True, exist_ok=True)
    trail = out / "cloudtrail"
    trail.mkdir(exist_ok=True)
    by_day: dict[str, list[dict[str, Any]]] = {}
    for r in logs.cloudtrail:
        by_day.setdefault(r["eventTime"][:10], []).append(r)
    for day, records in sorted(by_day.items()):
        records.sort(key=lambda r: (r["eventTime"], r["eventID"]))
        _write(trail / f"{day}.json", _dump({"Records": records}))
    signins = sorted(logs.signins, key=lambda r: (r["createdDateTime"], r["id"]))
    _write(out / "entra-signins.json", _dump({"value": signins}))
    audit = sorted(logs.audit, key=lambda r: (r["@timestamp"], r["_document_id"]))
    _write(out / "github-audit.json", "".join(_dump(r) for r in audit))

    inputs = out / "inputs"
    inputs.mkdir(exist_ok=True)
    honey = "# FAKE decoy keys written by reflex corpus generate.\naws_key_ids:\n" + "".join(
        f"  - {k}\n" for k in attacks.inputs.decoys
    )
    _write(inputs / "honey.yaml", honey)
    _write(inputs / "leaks.gitleaks.json", _dump(attacks.inputs.gitleaks))
    _write(out / LABELS_FILE, "".join(lb.model_dump_json() + "\n" for lb in attacks.labels))
    creds = [
        {
            "credential": c.credential,
            "principal": c.principal,
            "archetype": c.archetype,
            "source": c.source,
            "consumers": c.consumers,
        }
        for c in org.creds
    ]
    _write(out / CREDENTIALS_FILE, _dump(creds))
    meta = {
        "generator_version": GENERATOR_VERSION,
        "seed": seed,
        "start": start.isoformat(),
        "days": days,
        "credentials": len(creds),
        "events": len(logs.cloudtrail) + len(logs.signins) + len(logs.audit),
        "attacks": len(attacks.labels),
        "note": "Synthetic. Every credential, address and account here is fake.",
    }
    _write(out / META_FILE, _dump(meta))
    return meta


def log_files(folder: Path) -> list[Path]:
    """The log files of a generated corpus, in a stable order."""
    files = sorted((folder / "cloudtrail").glob("*.json"))
    return files + [
        p for p in (folder / "entra-signins.json", folder / "github-audit.json") if p.exists()
    ]


def load_labels(folder: Path) -> list[Label]:
    text = (folder / LABELS_FILE).read_text(encoding="utf-8")
    return [Label.model_validate_json(line) for line in text.splitlines() if line.strip()]


def _write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="\n")

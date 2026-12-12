"""The three synthetic bursts written out as the log files people export (v0.2 Sense, S1).

SYNTHETIC: built from the same builders as fixtures/burst-*, with fake accounts and
documentation IP ranges. Regenerate with scripts/make_fixtures.py.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tests import aws_burst, entra_burst, github_burst

AWS_FILE = "burst-aws.cloudtrail.json"
GITHUB_FILE = "burst-github.audit-log.json"
ENTRA_FILE = "burst-entra.signins.json"


def aws_records() -> dict[str, Any]:
    """CloudTrail as delivered to S3: {"Records": [...]}."""
    return {"Records": [e.cloudtrail(n) for n, e in enumerate(aws_burst.events(), start=1)]}


def github_export() -> list[dict[str, Any]]:
    """An org audit-log export: a JSON list of events, oldest first."""
    return sorted(github_burst.audit_events(), key=lambda e: e["@timestamp"])


def entra_signins() -> dict[str, Any]:
    """Service principal sign-ins in Graph's response shape."""
    return {"value": entra_burst.signins()}


FILES = {AWS_FILE: aws_records, GITHUB_FILE: github_export, ENTRA_FILE: entra_signins}


def write(folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    for name, build in FILES.items():
        text = json.dumps(build(), indent=2, sort_keys=True) + "\n"
        (folder / name).write_text(text, encoding="utf-8", newline="\n")
    return folder

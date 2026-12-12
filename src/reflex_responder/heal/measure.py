"""Consumer recall and precision on a generated corpus (BUILD_PLAN 20.3, 20.6 L2).

The ground truth is the ``consumers`` label of each credential in ``credentials.json``
(generator version 2). Consumers are found in the logs before the credential's first attack,
as a responder would see them. Short-lived sessions have no consumers and aren't scored."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from reflex_responder.corpus.generate import CREDENTIALS_FILE, load_labels, log_files
from reflex_responder.heal.consumers import find
from reflex_responder.models import Event, Grade
from reflex_responder.sense.detectors import agent_family
from reflex_responder.sense.logs import load_all


@dataclass
class Miss:
    seed: int
    credential: str
    archetype: str
    key: str
    why: str


@dataclass
class ConsumerScore:
    credentials: int = 0
    labelled: int = 0
    found: int = 0
    matched: int = 0
    possible: int = 0  # found consumers graded possible: seen from several unnamed addresses
    missed: list[Miss] = field(default_factory=list)
    extra: list[Miss] = field(default_factory=list)

    @property
    def recall(self) -> float:
        return self.matched / self.labelled if self.labelled else 1.0

    @property
    def precision(self) -> float:
        return (self.found - len(self.extra)) / self.found if self.found else 1.0

    def merge(self, other: ConsumerScore) -> ConsumerScore:
        return ConsumerScore(
            self.credentials + other.credentials,
            self.labelled + other.labelled,
            self.found + other.found,
            self.matched + other.matched,
            self.possible + other.possible,
            self.missed + other.missed,
            self.extra + other.extra,
        )


def label_key(label: dict[str, str]) -> tuple[str, str]:
    if label["by"] == "agent":
        return "agent", agent_family(label["agent"])
    return label["by"], label["key"]


def score(folder: Path, seed: int) -> ConsumerScore:
    creds = json.loads((folder / CREDENTIALS_FILE).read_text(encoding="utf-8"))
    cut: dict[str, datetime] = {}
    for lb in load_labels(folder):
        first = min(t for t in (lb.start, lb.exposed_at) if t is not None)
        cut[lb.credential] = min(cut.get(lb.credential, first), first)
    events: list[Event] = [e for f in load_all(log_files(folder)) for e in f.events]
    by_cred: dict[str, list[Event]] = {}
    for e in events:
        if e.credential_id:
            by_cred.setdefault(e.credential_id, []).append(e)

    out = ConsumerScore()
    for c in creds:
        if not c.get("consumers"):
            continue
        cred, archetype = c["credential"], c["archetype"]
        out.credentials += 1
        expected = {label_key(lb) for lb in c["consumers"]}
        consumers = find(by_cred.get(cred, []), cred, until=cut.get(cred))
        found = {(x.by, x.key) for x in consumers}
        out.possible += sum(1 for x in consumers if x.grade is Grade.POSSIBLE)
        out.labelled += len(expected)
        out.found += len(found)
        out.matched += len(expected & found)
        for by, key in sorted(expected - found):
            why = "never used before the cut" if not found else "not found"
            out.missed.append(Miss(seed, cred, archetype, f"{by}:{key}", why))
        for by, key in sorted(found - expected):
            out.extra.append(Miss(seed, cred, archetype, f"{by}:{key}", "no such consumer"))
    return out

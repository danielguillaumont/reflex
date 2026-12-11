"""Score a case against a lab's ground truth (BUILD_PLAN section 13).

Ground truth is JSON Lines, one action per line, written by the emulator as it acts:

    {"time": "...", "credential": "AKIA...", "action": "iam:CreateAccessKey",
     "region": "us-east-1", "result": "success", "management": true,
     "creates": {"kind": "access_key", "id": "AKIA..."}}

Only management events count toward trace recall, because CloudTrail LookupEvents never
returns data events (S3 object reads and similar). An action matches an unused suspect event
with the same credential, action and region within ``TOLERANCE`` of the emulator's clock.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from reflex_responder.models import Case, Event

GROUND_TRUTH_FILE = "ground_truth.jsonl"
TOLERANCE = timedelta(seconds=5)


def load_truth(path: Path) -> list[dict[str, Any]]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


@dataclass
class Ratio:
    found: int
    total: int

    @property
    def percent(self) -> float:
        return 100.0 if self.total == 0 else 100.0 * self.found / self.total

    def __str__(self) -> str:
        return f"{self.found}/{self.total} ({self.percent:.0f}%)"


@dataclass
class GateResult:
    trace: Ratio
    children: Ratio
    contamination: int
    honest_coverage: bool
    missing_actions: list[dict[str, Any]] = field(default_factory=list)
    missing_children: list[dict[str, Any]] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return (
            self.trace.found == self.trace.total
            and self.children.found == self.children.total
            and self.contamination == 0
            and self.honest_coverage
        )

    def rows(self) -> list[tuple[str, str, str]]:
        ok = "pass"
        return [
            ("Trace recall", str(self.trace), ok if self.trace.percent == 100 else "FAIL"),
            ("Children recall", str(self.children), ok if self.children.percent == 100 else "FAIL"),
            (
                "Responder contamination",
                str(self.contamination),
                ok if not self.contamination else "FAIL",
            ),
            (
                "Coverage honesty",
                "yes" if self.honest_coverage else "no",
                ok if self.honest_coverage else "FAIL",
            ),
        ]


def _time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def score(case: Case, truth: list[dict[str, Any]]) -> GateResult:
    suspect = case.suspect_events
    used: set[int] = set()
    actions = [a for a in truth if a.get("management", True)]
    missing: list[dict[str, Any]] = []
    for a in actions:
        hit = _match(a, suspect, used)
        if hit is None:
            missing.append(a)
        else:
            used.add(hit)
    created = [a["creates"] for a in truth if a.get("creates")]
    have = {(c.kind, c.id) for c in case.children}
    missing_children = [c for c in created if (c["kind"], c["id"]) not in have]
    contamination = sum(1 for e in suspect if e.user_agent and "reflex/" in e.user_agent)
    honest = all(c.available or c.reason for c in case.coverage)
    return GateResult(
        trace=Ratio(len(actions) - len(missing), len(actions)),
        children=Ratio(len(created) - len(missing_children), len(created)),
        contamination=contamination,
        honest_coverage=honest,
        missing_actions=missing,
        missing_children=missing_children,
    )


def _match(a: dict[str, Any], events: list[Event], used: set[int]) -> int | None:
    t = _time(a["time"])
    best: tuple[timedelta, int] | None = None
    for i, e in enumerate(events):
        if i in used or e.credential_id != a["credential"] or e.action != a["action"]:
            continue
        if a.get("region") and e.region != a["region"]:
            continue
        gap = abs(e.time - t)
        if gap <= TOLERANCE and (best is None or gap < best[0]):
            best = (gap, i)
    return None if best is None else best[1]

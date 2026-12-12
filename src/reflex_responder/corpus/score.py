"""``reflex corpus score``: replay a corpus one day at a time and count right and wrong alerts.

Each scored day is examined the way a daily scheduled ``reflex sense`` would examine it: learn
from every earlier event, look at that day. An alert is a true positive when it names an
attacked credential within the attack's time span (plus an hour); every other alert is a false
positive. A leaked credential counts as compromised from its leak time: an alert on the owner's
own use after the leak is right, not a false positive.

Denominators are benign credential-days: a (credential, day) pair with at least one benign
event. A compromised credential stops counting from the day it was compromised (in real life it
would be rotated), and alerts on it after that are set aside rather than scored."""

from __future__ import annotations

import bisect
import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from reflex_responder.corpus.attacks import Label
from reflex_responder.corpus.generate import CREDENTIALS_FILE, META_FILE, load_labels, log_files
from reflex_responder.models import Event
from reflex_responder.sense.alerts import Alert, group
from reflex_responder.sense.baseline import build
from reflex_responder.sense.inputs import HoneyList, load_leaks
from reflex_responder.sense.logs import load_all
from reflex_responder.sense.run import SenseRun, dedupe, detect
from reflex_responder.shadow.policy import Policy, split_suppressed
from reflex_responder.timeline import is_responder

LEARN_DAYS = 7
MATCH_AFTER = timedelta(hours=1)
DAY = timedelta(days=1)


@dataclass
class FalsePositive:
    seed: int
    day: str
    credential: str
    archetype: str
    detectors: list[str]
    reason: str


@dataclass
class AttackResult:
    seed: int
    label: Label
    detectors: list[str]
    first_signal: datetime | None

    @property
    def detected(self) -> bool:
        return bool(self.detectors)

    @property
    def as_expected(self) -> bool:
        return set(self.label.expected) <= set(self.detectors)

    @property
    def time_to_detect(self) -> timedelta | None:
        """From the attacker's first event. Negative for a leak flagged before the attacker
        arrived (the owner's own use after the leak)."""
        return self.first_signal - self.label.start if self.first_signal else None


@dataclass
class Score:
    seeds: list[int] = field(default_factory=list)
    events: int = 0
    credential_days: Counter[str] = field(default_factory=Counter)  # by archetype
    false_positives: list[FalsePositive] = field(default_factory=list)
    attacks: list[AttackResult] = field(default_factory=list)
    set_aside: int = 0
    suppressed: int = 0

    @property
    def benign_days(self) -> int:
        return sum(self.credential_days.values())

    def merge(self, other: Score) -> Score:
        return Score(
            seeds=self.seeds + other.seeds,
            events=self.events + other.events,
            credential_days=self.credential_days + other.credential_days,
            false_positives=self.false_positives + other.false_positives,
            attacks=self.attacks + other.attacks,
            set_aside=self.set_aside + other.set_aside,
            suppressed=self.suppressed + other.suppressed,
        )


def _archetypes(folder: Path) -> dict[str, str]:
    rows = json.loads((folder / CREDENTIALS_FILE).read_text(encoding="utf-8"))
    return {r["credential"]: r["archetype"] for r in rows}


def compromised_at(label: Label) -> datetime:
    return label.exposed_at or label.start


def _matches(alert: Alert, label: Label) -> bool:
    return (
        alert.credential == label.credential
        and compromised_at(label) <= alert.first_signal <= label.end + MATCH_AFTER
    )


def score(folder: Path, *, learn_days: int = LEARN_DAYS, policy: Policy | None = None) -> Score:
    meta = json.loads((folder / META_FILE).read_text(encoding="utf-8"))
    seed = int(meta["seed"])
    start = datetime.fromisoformat(meta["start"])
    days = int(meta["days"])
    labels = load_labels(folder)
    kinds = _archetypes(folder)
    honey = HoneyList.load(folder / "inputs" / "honey.yaml")
    leaks = load_leaks([folder / "inputs" / "leaks.gitleaks.json"])

    files = load_all(log_files(folder))
    events = sorted(dedupe(e for f in files for e in f.events), key=lambda e: e.time)
    for e in events:
        e.responder = is_responder(e)
    times = [e.time for e in events]
    issued = {i.child: i for f in files for i in f.issued}
    attack_refs = {ref for lb in labels for ref in lb.events}
    attacked_from = {
        lb.credential: compromised_at(lb).replace(hour=0, minute=0, second=0) for lb in labels
    }

    out = Score(seeds=[seed])
    found: dict[str, list[Alert]] = defaultdict(list)
    for d in range(learn_days, days):
        day0 = start + d * DAY
        lo, hi = bisect.bisect_left(times, day0), bisect.bisect_left(times, day0 + DAY)
        window = [e for e in events[lo:hi] if not e.responder]
        out.events += len(window)
        benign = _benign_days(window, attack_refs, attacked_from, day0)
        for cred in benign:
            out.credential_days[kinds.get(cred, "unknown")] += 1
        run = SenseRun(
            files=[],
            since=day0,
            baseline=build(events[:lo], until=day0),
            window=window,
            responder=[],
            issued=issued,
        )
        ranges = policy.known_networks() if policy else None
        signals, quiet = split_suppressed(
            detect(run, honey=honey, leaks=leaks, ranges=ranges), policy
        )
        out.suppressed += len(quiet)
        for alert in group(signals):
            hit = [lb for lb in labels if _matches(alert, lb)]
            if hit:
                found[hit[0].id].append(alert)
                continue
            since = attacked_from.get(alert.credential)
            if since is not None and day0 >= since:
                out.set_aside += 1  # a compromised credential, after the attack: not scored
                continue
            out.false_positives.append(
                FalsePositive(
                    seed=seed,
                    day=day0.date().isoformat(),
                    credential=alert.credential,
                    archetype=kinds.get(alert.credential, "unknown"),
                    detectors=alert.detectors,
                    reason=alert.reasons[0],
                )
            )
    for lb in labels:
        alerts = found.get(lb.id, [])
        out.attacks.append(
            AttackResult(
                seed=seed,
                label=lb,
                detectors=sorted({x for a in alerts for x in a.detectors}),
                first_signal=min((a.first_signal for a in alerts), default=None),
            )
        )
    return out


def _benign_days(
    window: list[Event], attack_refs: set[str], attacked_from: dict[str, datetime], day0: datetime
) -> set[str]:
    creds = set()
    for e in window:
        if not e.credential_id or e.raw_ref in attack_refs:
            continue
        since = attacked_from.get(e.credential_id)
        if since is not None and day0 >= since:
            continue
        creds.add(e.credential_id)
    return creds


def _ttd(t: timedelta | None) -> str:
    if t is None:
        return "-"
    secs = t.total_seconds()
    if secs < 0:
        return f"{-secs / 3600:.1f} h before (leak flagged on the owner's use)"
    return f"{secs:.0f} s"


def rate(n: int, days: int) -> str:
    return f"{100 * n / days:.2f}" if days else "n/a"


def markdown(s: Score, *, title: str = "Corpus score") -> str:
    fp = s.false_positives
    sessions = s.credential_days.get("ci-session", 0)
    lines = [
        f"# {title}",
        "",
        f"Seeds: {', '.join(map(str, s.seeds))}. {s.events:,} events examined over "
        f"{s.benign_days:,} benign credential-days ({s.benign_days - sessions:,} without CI "
        "sessions, which live for minutes).",
        "",
        "## False positives",
        "",
        "| | Alerts | Per 100 credential-days | Per 100 credential-days, without CI sessions |",
        "|---|---|---|---|",
        f"| **All** | **{len(fp)}** | **{rate(len(fp), s.benign_days)}** | "
        f"**{rate(len(fp), s.benign_days - sessions)}** |",
    ]
    by_det = Counter(x for f in fp for x in f.detectors)
    for det in sorted(by_det):
        lines.append(
            f"| {det} | {by_det[det]} | {rate(by_det[det], s.benign_days)} | "
            f"{rate(by_det[det], s.benign_days - sessions)} |"
        )
    lines += [
        "",
        "An alert with two detectors counts once in **All** and once in each detector's row. "
        f"{s.set_aside} alert(s) on compromised credentials after their attack were set aside. "
        f"{s.suppressed} signal(s) were suppressed by policy.",
        "",
        "### By credential type",
        "",
        "| Type | Credential-days | False positives | Per 100 |",
        "|---|---|---|---|",
    ]
    by_kind = Counter(f.archetype for f in fp)
    for kind in sorted(set(s.credential_days) | set(by_kind)):
        days = s.credential_days.get(kind, 0)
        lines.append(f"| {kind} | {days:,} | {by_kind[kind]} | {rate(by_kind[kind], days)} |")
    lines += [
        "",
        "## Attacks",
        "",
        "| Seed | Attack | Kind | Target type | Expected | Raised | Time to detect |",
        "|---|---|---|---|---|---|---|",
    ]
    for a in s.attacks:
        ttd = a.time_to_detect
        lines.append(
            f"| {a.seed} | {a.label.id} | {a.label.kind}{' (variant)' if a.label.variant else ''}"
            f" | {a.label.archetype} | {', '.join(a.label.expected) or 'none'} | "
            f"{', '.join(a.detectors) or 'nothing'} | "
            f"{_ttd(ttd)} |"
        )
    main = [a for a in s.attacks if not a.label.variant]
    var = [a for a in s.attacks if a.label.variant]
    lines += [
        "",
        f"v0.2-style attacks raising every expected detector: "
        f"**{sum(a.as_expected for a in main)}/{len(main)}**. "
        f"New variants raising any alert: **{sum(a.detected for a in var)}/{len(var)}**.",
        "",
        "## Every false positive",
        "",
        "| Seed | Day | Type | Credential | Detectors | First reason |",
        "|---|---|---|---|---|---|",
    ]
    for f in fp:
        cred = f.credential if len(f.credential) <= 24 else f.credential[:12] + "…"
        reason = f.reason.replace("|", "/")
        lines.append(
            f"| {f.seed} | {f.day} | {f.archetype} | `{cred}` | {', '.join(f.detectors)} | "
            f"{reason} |"
        )
    return "\n".join(lines) + "\n"

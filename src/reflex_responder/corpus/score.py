"""``reflex corpus score``: replay a corpus one day at a time and count right and wrong alerts.

Each scored day is examined the way a daily scheduled ``reflex sense`` would examine it: learn
from every earlier event, look at that day. An alert is a true positive when it names an
attacked credential within the attack's time span (plus an hour); every other alert is a false
positive. A leaked credential counts as compromised from its leak time: an alert on the owner's
own use after the leak is right, not a false positive.

With a policy, every day's alerts also go through the shadow engine, with one guard ledger for
the whole corpus. A decision inherits its alert's verdict: a ``would_act`` on an alert that is a
false positive is a wrong containment, and the v0.3 gate allows none. Time to contain runs from
the attacker's first event to the first ``would_act`` on that attack's alerts.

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
from reflex_responder.shadow.engine import OUTCOMES, Decision, Ledger, decide
from reflex_responder.shadow.lineage import follow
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
    outcomes: list[str] = field(default_factory=list)
    contained_at: datetime | None = None  # the first would_act's log time
    lands_at: datetime | None = None  # ...and after the ratify window

    @property
    def time_to_contain(self) -> timedelta | None:
        return self.contained_at - self.label.start if self.contained_at else None

    @property
    def time_to_land(self) -> timedelta | None:
        return self.lands_at - self.label.start if self.lands_at else None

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
class ScoredDecision:
    seed: int
    day: str
    archetype: str
    verdict: str  # "attack", "benign" or "set-aside"
    decision: Decision


@dataclass
class Score:
    seeds: list[int] = field(default_factory=list)
    events: int = 0
    credential_days: Counter[str] = field(default_factory=Counter)  # by archetype
    false_positives: list[FalsePositive] = field(default_factory=list)
    attacks: list[AttackResult] = field(default_factory=list)
    set_aside: int = 0
    suppressed: int = 0
    policy: str | None = None
    decisions: list[ScoredDecision] = field(default_factory=list)

    @property
    def wrong_containments(self) -> list[ScoredDecision]:
        return [
            d for d in self.decisions if d.verdict == "benign" and d.decision.outcome == "would_act"
        ]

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
            policy=self.policy or other.policy,
            decisions=self.decisions + other.decisions,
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


def score(
    folder: Path,
    *,
    learn_days: int = LEARN_DAYS,
    policy: Policy | None = None,
    policy_name: str | None = None,
    detectors: frozenset[str] | None = None,
    maturity: timedelta | None = None,
) -> Score:
    """``detectors`` limits Sense to those detectors, to replay an earlier release's results.
    ``maturity`` is v3.0's baseline maturity (off by default, as before v3.0)."""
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
    made = [m for f in files for m in f.made]
    # v3.0: what Sense reads beside events. Each day sees only its own.
    impairments = [x for f in files for x in f.impairments]
    footholds = [x for f in files for x in f.footholds]
    buckets = {b for f in files for b in f.trail_buckets}
    acted: list[Decision] = []
    attack_refs = {ref for lb in labels for ref in lb.events}
    attacked_from = {
        lb.credential: compromised_at(lb).replace(hour=0, minute=0, second=0) for lb in labels
    }

    out = Score(seeds=[seed], policy=policy_name if policy else None)
    found: dict[str, list[Alert]] = defaultdict(list)
    ledger = Ledger()
    verdicts: dict[str, tuple[str, str | None]] = {}  # alert id -> (verdict, label id)
    by_label: dict[str, list[Decision]] = defaultdict(list)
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
            baseline=build(events[:lo], until=day0, maturity=maturity),
            window=window,
            responder=[],
            issued=issued,
            impairments=[x for x in impairments if day0 <= x.at < day0 + DAY],
            trail_buckets=buckets,
            footholds=[x for x in footholds if day0 <= x.at < day0 + DAY],
        )
        ranges = policy.known_networks() if policy else None
        raw = detect(run, honey=honey, leaks=leaks, ranges=ranges)
        if detectors is not None:
            raw = [s for s in raw if s.detector in detectors]
        signals, quiet = split_suppressed(raw, policy)
        out.suppressed += len(quiet)
        raised, silenced = group(signals), group(quiet)
        for alert in silenced:
            verdicts[alert.id] = _verdict(alert, labels, attacked_from, day0)
        for alert in raised:
            verdicts[alert.id] = _verdict(alert, labels, attacked_from, day0)
            verdict, label = verdicts[alert.id]
            if label:
                found[label].append(alert)
                continue
            if verdict == "set-aside":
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
        if policy is None:
            continue
        decided = decide(raised, policy, run.baseline, suppressed=silenced, ledger=ledger)
        acted += decided
        if policy.follow_children:
            decided += follow(acted, made, policy, run.baseline, ledger=ledger)
        for dec in decided:
            verdict, label = verdicts[dec.alert]
            out.decisions.append(
                ScoredDecision(
                    seed=seed,
                    day=day0.date().isoformat(),
                    archetype=kinds.get(dec.credential, "unknown"),
                    verdict=verdict,
                    decision=dec,
                )
            )
            if label:
                by_label[label].append(dec)
    for lb in labels:
        alerts = found.get(lb.id, [])
        decs = by_label.get(lb.id, [])
        acted = [d for d in decs if d.outcome == "would_act"]
        outcomes: list[str] = sorted({str(d.outcome) for d in decs})
        if alerts and not decs:
            # The engine makes one final decision per credential and action, so an attack on a
            # credential already switched off (rightly or wrongly) gets no decision of its own.
            earlier = [
                d.decision
                for d in out.decisions
                if d.decision.credential == lb.credential and d.decision.fires_at < lb.start
            ]
            outcomes = sorted({f"earlier {d.outcome}" for d in earlier})
        out.attacks.append(
            AttackResult(
                seed=seed,
                label=lb,
                detectors=sorted({x for a in alerts for x in a.detectors}),
                first_signal=min((a.first_signal for a in alerts), default=None),
                outcomes=outcomes,
                contained_at=min((d.fires_at for d in acted), default=None),
                lands_at=min((d.lands_at for d in acted if d.lands_at), default=None),
            )
        )
    return out


def _verdict(
    alert: Alert, labels: list[Label], attacked_from: dict[str, datetime], day0: datetime
) -> tuple[str, str | None]:
    hit = [lb for lb in labels if _matches(alert, lb)]
    if hit:
        return "attack", hit[0].id
    since = attacked_from.get(alert.credential)
    if since is not None and day0 >= since:
        return "set-aside", None
    return "benign", None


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


def _decisions(s: Score) -> list[str]:
    if s.policy is None:
        return []
    wrong = s.wrong_containments
    lines = [
        f"## Shadow decisions (policy `{s.policy}`)",
        "",
        "| Alert verdict | " + " | ".join(OUTCOMES) + " |",
        "|---" * (len(OUTCOMES) + 1) + "|",
    ]
    for verdict in ("attack", "benign", "set-aside"):
        n = Counter(d.decision.outcome for d in s.decisions if d.verdict == verdict)
        lines.append(f"| {verdict} | " + " | ".join(str(n[o]) for o in OUTCOMES) + " |")
    lines += [
        "",
        f"**Wrong containments** (`would_act` on a benign credential): **{len(wrong)}** in "
        f"{s.benign_days:,} benign credential-days.",
        "",
    ]
    for w in wrong:
        d = w.decision
        lines.append(
            f"- Seed {w.seed}, {w.day}, {w.archetype}: {d.action} on `{d.credential}` by "
            f"policy `{d.policy}` ({', '.join(d.detectors)})."
        )
    lines += [
        "",
        "### Time to contain (log time, from the attacker's first event)",
        "",
        "| Seed | Attack | Kind | Outcomes | To would_act | After the ratify window |",
        "|---|---|---|---|---|---|",
    ]
    for a in s.attacks:
        lines.append(
            f"| {a.seed} | {a.label.id} | {a.label.kind} | {', '.join(a.outcomes) or 'none'} | "
            f"{_ttd(a.time_to_contain)} | {_ttd(a.time_to_land)} |"
        )
    contained = [a for a in s.attacks if not a.label.variant and a.contained_at]
    main = [a for a in s.attacks if not a.label.variant]
    lines += [
        "",
        f"v0.2-style attacks with a `would_act`: **{len(contained)}/{len(main)}** (the rest end "
        "in `would_ask` where the only action is irreversible, or in a guard).",
        "",
    ]
    return lines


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
        *_decisions(s),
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

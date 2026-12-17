"""One Sense run: read files, learn the baseline, pick out the window to examine."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from reflex_responder.models import Event
from reflex_responder.sense import detectors
from reflex_responder.sense.baseline import Baseline, build
from reflex_responder.sense.inputs import HoneyList, LeakReport
from reflex_responder.sense.logs import (
    Exposure,
    Foothold,
    Impairment,
    Issuance,
    LogFile,
    SecretRead,
    WorkflowRun,
    load_all,
)
from reflex_responder.sense.networks import KnownNetworks
from reflex_responder.sense.salesforce import Pull
from reflex_responder.sense.signals import Signal
from reflex_responder.sessions.signins import Records
from reflex_responder.timeline import DEFAULT, Responders, is_responder
from reflex_responder.trust.exchanges import Exchange
from reflex_responder.trust.oidc import OidcConfig


@dataclass
class CredentialSummary:
    credential: str
    principal: str | None
    source: str
    in_window: int
    learned: int
    new_networks: list[str] = field(default_factory=list)
    new_agents: list[str] = field(default_factory=list)


@dataclass
class SenseRun:
    files: list[LogFile]
    since: datetime
    baseline: Baseline
    window: list[Event]
    responder: list[Event]
    issued: dict[str, Issuance] = field(default_factory=dict)
    exposures: list[Exposure] = field(default_factory=list)  # from CloudTrail (v2.0)
    impairments: list[Impairment] = field(default_factory=list)  # v3.0
    trail_buckets: set[str] = field(default_factory=set)  # v3.0
    quiet: list[Quiet] = field(default_factory=list)  # v3.0: sources that stopped early
    footholds: list[Foothold] = field(default_factory=list)  # v3.0
    pulls: list[Pull] = field(default_factory=list)  # v6.0
    runs: list[WorkflowRun] = field(default_factory=list)  # v7.0
    secret_reads: list[SecretRead] = field(default_factory=list)  # v7.0
    people: Records = field(default_factory=Records)  # v8.0: people's sign-ins, apart
    exchanges: list[Exchange] = field(default_factory=list)  # v9.0: web identity exchanges

    @property
    def skipped(self) -> int:
        return sum(f.skipped for f in self.files)

    def summary(self) -> list[CredentialSummary]:
        rows: dict[str, CredentialSummary] = {}
        for e in self.window:
            cred = str(e.credential_id)
            known = self.baseline.get(cred)
            row = rows.setdefault(
                cred,
                CredentialSummary(
                    credential=cred,
                    principal=e.principal or (known.principal if known else None),
                    source=e.source,
                    in_window=0,
                    learned=known.events if known else 0,
                ),
            )
            row.in_window += 1
            if e.ip and not (known and known.knows_network(e.ip)) and e.ip not in row.new_networks:
                row.new_networks.append(e.ip)
            if (
                e.user_agent
                and not (known and known.knows_agent(e.user_agent))
                and e.user_agent not in row.new_agents
            ):
                row.new_agents.append(e.user_agent)
        return sorted(rows.values(), key=lambda r: (-r.in_window, r.credential))


def run(
    paths: list[Path],
    *,
    window: timedelta,
    since: datetime | None = None,
    baseline: Baseline | None = None,
    own: Responders = DEFAULT,
    trail_buckets: Iterable[str] = (),
    maturity: timedelta | None = None,
) -> SenseRun:
    """Events before ``since`` (default: ``window`` before the newest event) are learned as
    normal; events from ``since`` on are examined. Reflex's own calls are set aside."""
    files = load_all(paths)
    events = sorted(dedupe(e for f in files for e in f.events), key=lambda e: e.time)
    for e in events:
        e.responder = is_responder(e, own)
    people = Records()
    for f in files:
        if f.people is not None:
            people.extend(f.people)
    # v8.0: a run with only people's records takes its window from them; otherwise as before.
    times = [s.at for s in people.signins] + [d.at for d in people.devices]
    times += [m.at for m in people.methods] + [x.at for x in people.tokens]
    newest = events[-1].time if events else max(times) if times else datetime.now(UTC)
    start = since or newest - window
    learned = build([e for e in events if e.time < start], until=start, maturity=maturity)
    exchanges = sorted((x for f in files for x in f.exchanges), key=lambda x: (x.at, x.ref or ""))
    for x in exchanges:  # v9.0: each role's subjects, learned like everything else
        if x.at < start and x.subject and not x.refused and x.provider == "aws":
            known = learned.subjects.setdefault(x.target, [])
            if x.subject not in known:
                known.append(x.subject)
    for role in learned.subjects:
        learned.subjects[role].sort()
    if baseline is not None:
        learned = baseline.merge(learned)
    return SenseRun(
        files=files,
        since=start,
        baseline=learned,
        window=[e for e in events if e.time >= start and not e.responder],
        responder=[e for e in events if e.responder],
        issued={i.child: i for f in files for i in f.issued},
        exposures=[x for f in files for x in f.exposures],
        impairments=[x for f in files for x in f.impairments],
        trail_buckets={b for f in files for b in f.trail_buckets} | set(trail_buckets),
        quiet=quiet_sources(events),
        footholds=[x for f in files for x in f.footholds],
        pulls=sorted((x for f in files for x in f.pulls), key=lambda p: (p.time, p.raw_ref or "")),
        runs=sorted((x for f in files for x in f.runs), key=lambda r: (r.time, r.raw_ref)),
        secret_reads=sorted(
            (x for f in files for x in f.secret_reads), key=lambda s: (s.time, s.raw_ref or "")
        ),
        people=people,
        exchanges=exchanges,
    )


QUIET_AFTER = timedelta(hours=2)


@dataclass(frozen=True)
class Quiet:
    """A log source whose records stop while the others go on (v3.0): a gap, never quiet."""

    source: str
    last: datetime
    others_until: datetime

    @property
    def text(self) -> str:
        return (
            f"{self.source} has no records after {self.last.isoformat()}, while other logs go "
            f"on to {self.others_until.isoformat()}. Anything after that is Unknown, not quiet: "
            "check that its export or logging is still on."
        )


def quiet_sources(events: list[Event], after: timedelta = QUIET_AFTER) -> list[Quiet]:
    last: dict[str, datetime] = {}
    for e in events:
        last[e.source] = max(last.get(e.source, e.time), e.time)
    out = []
    for source, t in sorted(last.items()):
        others = [u for s, u in last.items() if s != source]
        if others and max(others) - t > after:
            out.append(Quiet(source, t, max(others)))
    return out


SIGNALS_FILE = "signals.jsonl"


def detect(
    result: SenseRun,
    *,
    honey: HoneyList | None = None,
    leaks: LeakReport | None = None,
    ranges: KnownNetworks | None = None,
    own: Responders = DEFAULT,
    agents: dict[str, Any] | None = None,
    members: set[str] | None = None,
    links: dict[str, str] | None = None,
    oidc: OidcConfig | None = None,
) -> list[Signal]:
    """Run every detector over the window. Signals come back in log-time order. ``ranges``
    (a policy's known networks) count as known places for the burst and new-network rules."""
    signals = detectors.new_place_burst(result.window, result.baseline, result.issued, ranges)
    signals += detectors.session_elsewhere(result.window, result.issued)
    signals += detectors.ai_spend(result.window, result.baseline)
    signals += detectors.workload_new_network(result.window, result.baseline, ranges)
    signals += detectors.recon_sweep(result.window, result.baseline, ranges)
    signals += detectors.fan_out(result.window, result.baseline, result.issued, ranges)
    signals += detectors.posing_as_reflex(result.window, own)
    signals += detectors.defences_impaired(
        result.impairments, result.baseline, result.trail_buckets, since=result.since
    )
    signals += detectors.github_defences_impaired(result.window)
    signals += detectors.spreading(result.window)
    signals += detectors.bulk_pull(result.pulls, since=result.since)
    signals += detectors.integration_sweep(result.window, result.baseline)
    signals += detectors.secret_harvest(result.secret_reads, since=result.since)
    if agents is not None and members is not None:
        signals += detectors.agent_outsider(result.runs, agents, members, since=result.since)
    if result.people.signins:  # v8.0
        signals += detectors.phished_signin(result.people, since=result.since)
        signals += detectors.person_foothold(result.people, since=result.since, links=links)
    if result.exchanges:  # v9.0
        signals += detectors.new_subject(
            result.exchanges, result.baseline, since=result.since, oidc=oidc
        )
        if oidc is not None and oidc.has_ranges:
            signals += detectors.off_runners(result.exchanges, oidc, since=result.since)
    signals += detectors.footholds(
        result.footholds, result.window, result.baseline, since=result.since
    )
    if honey is not None:
        signals += detectors.honey_touch(result.window, honey)
    if leaks is not None:
        signals += detectors.known_leak(result.window, leaks)
        signals += detectors.mass_exposure(leaks)
    exposures = result.exposures + (leaks.exposures if leaks is not None else [])
    if exposures:
        signals += detectors.reported_exposed(
            result.window, result.baseline, exposures, since=result.since
        )
    return sorted(signals, key=lambda s: (s.time, s.detector, s.credential))


def save_signals(signals: list[Signal], folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / SIGNALS_FILE
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for s in signals:
            fh.write(s.model_dump_json() + "\n")
    return path


def dedupe(events: Iterable[Event]) -> list[Event]:
    """CloudTrail and GitHub streams deliver at least once, so the same record can arrive twice
    (or in two overlapping files). Keep the first copy of each record ID."""
    seen: set[str] = set()
    out = []
    for e in events:
        if e.raw_ref:
            if e.raw_ref in seen:
                continue
            seen.add(e.raw_ref)
        out.append(e)
    return out


def short(credential: str) -> str:
    """Long credential IDs (GitHub hashed tokens) shortened for display."""
    return credential if len(credential) <= 24 else f"{credential[:12]}…{credential[-4:]}"

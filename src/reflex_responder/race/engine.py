"""The race loop (BUILD_PLAN 21.1): attacker calls, log delivery and Reflex's polls on one clock.

The Reflex side calls the same functions the CLI does: Sense's ``detect``, the policy's
suppressions, alert grouping, Shadow's ``decide``, React's ``enqueue``, ``approve`` and
``apply_due`` with React's real executors. Nothing here is a race-only detector or shortcut."""

from __future__ import annotations

import heapq
import json
import random
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from reflex_responder import shrink
from reflex_responder.corpus.records import Logs
from reflex_responder.models import Event
from reflex_responder.race.attack import SPEEDS, STAGES, Attacker
from reflex_responder.race.delivery import CLOUDTRAIL, ENTRA, GITHUB, Delay, fmt
from reflex_responder.race.scenarios import ADVERSARIES, ORG, SCENARIOS, Scenario
from reflex_responder.race.world import ACCOUNT, TENANT, World
from reflex_responder.react.executors import available
from reflex_responder.react.queue import apply_due, approve, enqueue
from reflex_responder.react.simulated import SimulatedGraph, SimulatedIam
from reflex_responder.react.state import State
from reflex_responder.sense.alerts import Alert
from reflex_responder.sense.alerts import group as group_alerts
from reflex_responder.sense.baseline import Baseline, build
from reflex_responder.sense.detectors import UP_TO_V1, UP_TO_V2
from reflex_responder.sense.logs import (
    Exposure,
    Foothold,
    Impairment,
    Issuance,
    Made,
    from_records,
)
from reflex_responder.sense.run import SenseRun, detect
from reflex_responder.shadow.engine import Decision, Ledger, decide
from reflex_responder.shadow.lineage import follow
from reflex_responder.shadow.policy import Policy, load, split_suppressed
from reflex_responder.timeline import is_responder

SCHEMA = 1
RACE_FILE = "race.json"
T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
HISTORY = timedelta(days=14)
WINDOW = timedelta(hours=24)  # Sense examines the last day; the weeks before are its baseline
EXAMPLE = Path(__file__).resolve().parents[1] / "react" / "example.yaml"
V1_POLICY = Path(__file__).resolve().parent / "policy-v1.yaml"
V2_POLICY = Path(__file__).resolve().parent / "policy-v2.yaml"
V1_CONTENDERS = ("unopposed", "shadow", "react-15m", "react-5m", "react-oncall", "react-principal")
# react-v2: the example policy as v2.0 ships it (lineage on).
V2_CONTENDERS = ("react-v2", "react-v2-shrunk")
# v3.0: the example policy as shipped, every detector, baseline maturity, and Reflex's own calls
# known by identity, not by user agent alone.
V3_CONTENDERS = ("react-v3",)
CONTENDERS = (*V1_CONTENDERS, *V2_CONTENDERS, *V3_CONTENDERS)
MATURITY = timedelta(days=3)
# Contenders that race an earlier release as it shipped: its policy, detectors and trust.
LEGACY = frozenset((*V1_CONTENDERS, *V2_CONTENDERS))
ROUTES = ("private", "public")
# v1.0's contenders race v1.0's Reflex: its policy and its detectors, so published races replay.
# react-principal: the same rules, switching off the whole principal instead of one credential,
# with actions v0.4 already has (both Tier 1, both undone by reflex react undo).
PRINCIPAL_ACTIONS = {
    "aws.deactivate_access_key": "aws.deny_all_inline",
    "entra.remove_client_secret": "entra.disable_service_principal",
}
SOURCES = {"cloudtrail": "aws", "signins": "entra", "audit": "github", "directory": "entra"}


@dataclass(frozen=True)
class Settings:
    """Everything a race depends on. The same settings give the same race, byte for byte."""

    seed: int
    attacker: str = "minimal"
    speed: str = "agentic"
    contender: str = "react-15m"
    cloudtrail: Delay = CLOUDTRAIL
    entra: Delay = ENTRA
    github: Delay = GITHUB
    propagation: timedelta = timedelta(seconds=30)
    poll: timedelta = timedelta(minutes=1)
    oncall: timedelta = timedelta(minutes=30)
    duration: timedelta = timedelta(hours=6)
    # v2.0 leak routes (BUILD_PLAN 22.4). Private: stolen, never reported (v1.0's race). Public:
    # pushed to a public repository; a provider reports it, and the attacker comes after.
    route: str = "private"
    expose_after: timedelta = timedelta(seconds=10)  # push to the provider's report (Unit 42)
    first_use: timedelta = timedelta(minutes=2)  # push to the attacker's first call (Orca)

    def check(self) -> None:
        if self.attacker not in SCENARIOS:
            raise ValueError(f"no attacker {self.attacker!r}; try {', '.join(SCENARIOS)}")
        if self.speed not in SPEEDS:
            raise ValueError(f"no speed {self.speed!r}; try {', '.join(SPEEDS)}")
        if self.contender not in CONTENDERS:
            raise ValueError(f"no contender {self.contender!r}; try {', '.join(CONTENDERS)}")
        if self.poll <= timedelta(0) or self.duration <= timedelta(0):
            raise ValueError("the poll interval and the duration must be positive")
        if self.route not in ROUTES:
            raise ValueError(f"no route {self.route!r}; try {', '.join(ROUTES)}")
        if self.route == "public" and self.expose_after < timedelta(0):
            raise ValueError("the exposure report can't come before the push")

    def delay(self, source: str) -> Delay:
        return {
            "cloudtrail": self.cloudtrail,
            "signins": self.entra,
            "directory": self.entra,
            "audit": self.github,
        }[source]

    def describe(self) -> dict[str, Any]:
        return {
            "seed": self.seed,
            "attacker": self.attacker,
            "speed": self.speed,
            "contender": self.contender,
            "delays": {
                "cloudtrail": self.cloudtrail.describe(),
                "entra_signins": self.entra.describe(),
                "github_audit": self.github.describe(),
                "containment_propagation": fmt(self.propagation) + " (assumption: no figure found)",
            },
            "poll": fmt(self.poll),
            "oncall": fmt(self.oncall) if self.contender == "react-oncall" else None,
            "duration": fmt(self.duration),
            **(
                {
                    "route": "public",
                    "leak": {
                        "push_to_report": fmt(self.expose_after)
                        + " (assumption: Unit 42 saw 10s once)",
                        "push_to_first_call": fmt(self.first_use)
                        + " (assumption: 47s to 5m reported)",
                        "report_to_reflex": "the log delay (assumption: no figure found)",
                    },
                }
                if self.route == "public"
                else {}
            ),
        }


def policy_for(contender: str, *, today: date) -> Policy:
    """The contender's policy: v1.0's example policy for the v1.0 contenders, with their ratify
    window or actions; the example policy as shipped for ``react-v2``."""
    if contender in V3_CONTENDERS:
        return load(EXAMPLE, today=today)
    rules = load(V2_POLICY if contender.startswith("react-v2") else V1_POLICY, today=today)
    if contender == "react-5m":
        rules = rules.model_copy(update={"ratify_window": timedelta(minutes=5)})
    if contender == "react-principal":
        raw = rules.model_dump()
        for rule in raw["policies"]:
            rule["do"] = PRINCIPAL_ACTIONS.get(rule["do"], rule["do"])
        rules = Policy.model_validate(raw)
    return rules


@dataclass(order=True)
class _Pending:
    deliver_at: datetime
    seq: int
    source: str = field(compare=False)
    record: dict[str, Any] = field(compare=False)
    ref: str = field(compare=False)


def _iso(t: datetime | None) -> str | None:
    return None if t is None else t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ref(source: str, r: dict[str, Any]) -> str:
    if source == "cloudtrail":
        return f"cloudtrail:{r['awsRegion']}:{r['eventID']}"
    if source == "signins":
        return f"signin:{r['id']}"
    if source == "directory":
        return f"directory:{r['id']}"
    if source == "report":
        return f"report:{r['by']}"
    return f"audit:{r['_document_id']}"


class Race:
    def __init__(
        self,
        settings: Settings,
        folder: Path,
        *,
        scenario: Scenario | None = None,
        t0: datetime = T0,
    ) -> None:
        """``scenario`` and ``t0`` replace the named attacker and the usual start, for replays
        of recorded traffic with no attacker (the benchmark's benign cost)."""
        if scenario is None:
            settings.check()
        self.s = settings
        self.folder = folder
        self.scenario: Scenario = scenario or SCENARIOS[settings.attacker]()
        self.t0 = t0
        self.since = t0 - WINDOW
        self.end = t0 + settings.duration
        self.logs = Logs(settings.seed)
        self.world = World(self.logs, propagation=settings.propagation)
        self.delivery_rng = random.Random(f"{settings.seed}:delivery")  # noqa: S311 - a reproducible simulation, not a secret
        self.directory_rng = random.Random(f"{settings.seed}:directory")  # noqa: S311 - a reproducible simulation, not a secret
        self.report_rng = random.Random(f"{settings.seed}:report")  # noqa: S311 - a reproducible simulation, not a secret
        self.push = t0 - settings.first_use if settings.route == "public" else None
        self.exposures: list[Exposure] = []
        self.pending: list[_Pending] = []
        self.counts = dict.fromkeys(SOURCES, 0)
        self.seq = 0
        self.events: list[Event] = []
        self.issued: dict[str, Issuance] = {}
        self.made: list[Made] = []
        self.impairments: list[Impairment] = []
        self.footholds: list[Foothold] = []
        self.trail_buckets: set[str] = set()
        self.delivered: dict[str, datetime] = {}
        self.reflex: list[dict[str, Any]] = []
        self.rules = policy_for(settings.contender, today=t0.date())
        self.ranges = self.rules.known_networks()
        if (folder / "state").is_dir() and any((folder / "state").iterdir()):
            # React's state would carry the last race's actions into this one.
            raise ValueError(f"{folder} already holds a race. Give an empty or new --out folder.")
        self.state = State(folder / "state")
        self.ledger = Ledger()
        self.alerts_seen: dict[str, datetime] = {}
        self.decisions: dict[str, Decision] = {}
        self.handled: set[str] = set()
        self.dirty = False
        self.baseline = self._history()
        self.attacker = Attacker(
            self.scenario.plan,
            self.scenario.leaked,
            self.world,
            self.logs,
            random.Random(f"{settings.seed}:attacker"),  # noqa: S311 - a reproducible simulation, not a secret
            SPEEDS[settings.speed],
            ua=self.scenario.ua,
            decoys=self.scenario.decoys,
        )
        self.executors = available(
            self.state,
            iam=SimulatedIam(self.world),
            graph=SimulatedGraph(self.world),
            clock=lambda: self.world.now,
        )

    # -- before the leak ------------------------------------------------------------------

    def _history(self) -> Baseline:
        """Weeks of normal use. Records older than Sense's window are what its baseline was
        learned from; the last day is delivered as usual and examined."""
        start = self.t0 - HISTORY
        self.scenario.setup(self.world, start)
        self.scenario.history(self.logs, random.Random(f"{self.s.seed}:history"), start, self.t0)  # noqa: S311 - a reproducible simulation, not a secret
        old: list[dict[str, Any]] = []
        for source in SOURCES:
            records = getattr(self.logs, source)
            for r in records:
                if self._time(source, r) < self.since:
                    old.append(r)
                else:
                    self._schedule(source, r)
            self.counts[source] = len(records)
        events = from_records("history", old).events if old else []
        if self.push is not None:
            self._report(self.push + self.s.expose_after)
        if self.s.contender.endswith("-shrunk"):
            # Shrink applied before the leak, from everything the key did until then.
            ct = [r for r in self.logs.cloudtrail if self._time("cloudtrail", r) < self.t0]
            used = shrink.usage(from_records("shrink", ct).events) if ct else {}
            self.world.shrunk = {
                arn.rsplit("/", 1)[-1]: u for arn, u in used.items() if ":user/" in arn
            }
        young = MATURITY if self.s.contender in V3_CONTENDERS else None
        return build(events, until=self.since, maturity=young)

    def _report(self, t: datetime) -> None:
        """The provider's report that the leaked credential is public (v2.0). AWS attaches its
        quarantine policy, which CloudTrail records; GitHub opens a secret scanning alert. Entra
        sends nothing Reflex reads. Delays come from their own stream, so the rest of the race
        draws the same delays as the private route. The race doesn't model what the quarantine
        policy itself denies (TODO(verify): AWSCompromisedKeyQuarantineV3's actions)."""
        leaked = self.scenario.leaked
        if leaked.kind == "aws_key":
            r: dict[str, Any] = {
                "eventVersion": "1.11",
                "eventTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "eventSource": "iam.amazonaws.com",
                "eventName": "AttachUserPolicy",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "iam.amazonaws.com",
                "userAgent": "iam.amazonaws.com",
                "eventID": f"{self.s.seed:08x}-0000-4000-8000-quarantine00",
                "eventType": "AwsApiCall",
                "recipientAccountId": ACCOUNT,
                "userIdentity": {"type": "AWSService", "invokedBy": "iam.amazonaws.com"},
                "requestParameters": {
                    "userName": leaked.user,
                    "policyArn": "arn:aws:iam::aws:policy/AWSCompromisedKeyQuarantineV3",
                },
                "responseElements": None,
            }
            source = "cloudtrail"
        elif leaked.kind == "github_token":
            r = {"by": "github", "credential": leaked.credential, "at": t.isoformat()}
            source = "report"
        else:
            return
        delay = self.s.delay("audit" if source == "report" else source).draw(self.report_rng)
        self.seq += 1
        heapq.heappush(self.pending, _Pending(t + delay, self.seq, source, r, _ref(source, r)))

    @staticmethod
    def _time(source: str, r: dict[str, Any]) -> datetime:
        if source == "cloudtrail":
            raw = str(r["eventTime"])
        elif source == "signins":
            raw = str(r["createdDateTime"])
        elif source == "directory":
            raw = str(r["activityDateTime"])
        else:
            return datetime.fromtimestamp(int(r["@timestamp"]) / 1000, tz=UTC)
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))

    def _schedule(self, source: str, r: dict[str, Any]) -> None:
        t = self._time(source, r)
        # Directory audits draw from their own stream, so v1.0's races keep their delays.
        rng = self.directory_rng if source == "directory" else self.delivery_rng
        delay = self.s.delay(source).draw(rng)
        self.seq += 1
        heapq.heappush(self.pending, _Pending(t + delay, self.seq, source, r, _ref(source, r)))

    def _collect(self) -> None:
        """Schedule every record written since the last call."""
        for source in SOURCES:
            records = getattr(self.logs, source)
            for r in records[self.counts[source] :]:
                stopped = self.world.trail_stopped
                if source == "cloudtrail" and stopped and self._time(source, r) > stopped:
                    continue  # v3.0 blinder: the trail is off, so CloudTrail writes nothing
                self._schedule(source, r)
            self.counts[source] = len(records)

    # -- the race -------------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        attacker_next: datetime | None = self.t0
        # On the public route Reflex is watching from the push, before the attacker's first call.
        poll_next = self.push if self.push is not None else self.t0
        while True:
            if attacker_next is not None and attacker_next <= poll_next:
                if attacker_next > self.end:
                    attacker_next = None
                    continue
                self.world.now = attacker_next
                attacker_next = self.attacker.act(attacker_next)
                self._collect()
                continue
            if poll_next > self.end:
                break
            self.world.now = poll_next
            self._poll(poll_next)
            self._collect()  # Reflex's own containment calls are logged too
            poll_next += self.s.poll
        self.state.save()
        return self._result()

    def _poll(self, now: datetime) -> None:
        arrived = []
        while self.pending and self.pending[0].deliver_at <= now:
            arrived.append(heapq.heappop(self.pending))
        for p in arrived:
            self.delivered[p.ref] = p.deliver_at
            if p.source == "report":
                at = datetime.fromisoformat(str(p.record["at"]))
                by = "GitHub secret scanning"
                self.exposures.append(Exposure(p.record["credential"], None, at, by, ORG))
                self.dirty = True
                continue
            f = from_records(p.source, [p.record])
            for e in f.events:
                # Earlier contenders trusted Reflex's user agent alone, as v2.0 did (v3.0 fix).
                e.responder = is_responder(e, trust_mark=self.s.contender in LEGACY)
            self.events += f.events
            self.issued.update({i.child: i for i in f.issued})
            legacy = self.s.contender in LEGACY
            # Earlier releases followed no foothold, and trusted any quarantine attachment.
            self.made += [m for m in f.made if not (legacy and m.kind.endswith("-foothold"))]
            self.exposures += [replace(x, confirmed=True) if legacy else x for x in f.exposures]
            self.impairments += f.impairments
            self.footholds += f.footholds
            self.trail_buckets |= f.trail_buckets
            self.dirty = True
        if self.s.contender == "unopposed":
            return
        if self.dirty:
            self.dirty = False
            self._sense(now)
        if self.s.contender == "shadow":
            return
        if self.s.contender == "react-oncall":
            self._oncall(now)
        for a, what in apply_due(self.rules, self.state, self.executors, execute=True, now=now):
            self._note(now, what if what in ("applied", "noop") else "held", a.credential, a.action)

    def _sense(self, now: datetime) -> None:
        window = sorted(
            (e for e in self.events if e.time >= self.since and not e.responder),
            key=lambda e: (e.time, e.raw_ref or ""),
        )
        run = SenseRun(
            files=[],
            since=self.since,
            baseline=self.baseline,
            window=window,
            responder=[e for e in self.events if e.responder],
            issued=self.issued,
            exposures=self.exposures,
            impairments=self.impairments,
            trail_buckets=self.trail_buckets,
            footholds=self.footholds,
        )
        found = detect(run, ranges=self.ranges)
        if self.s.contender in V1_CONTENDERS:
            found = [s for s in found if s.detector in UP_TO_V1]
        elif self.s.contender in LEGACY:
            found = [s for s in found if s.detector in UP_TO_V2]
        signals, quiet = split_suppressed(found, self.rules)
        raised = group_alerts(signals)
        for alert in raised:
            if alert.id not in self.alerts_seen:
                self.alerts_seen[alert.id] = now
                self._note(now, "alert", alert.credential, self._alert_detail(alert))
        new = decide(
            raised, self.rules, self.baseline, suppressed=group_alerts(quiet), ledger=self.ledger
        )
        for d in new:
            if d.id in self.decisions:
                continue
            self.decisions[d.id] = d
            self._note(now, d.outcome, d.credential, d.action)
        if self.rules.follow_children:
            acted = list(self.decisions.values())
            children = follow(acted, self.made, self.rules, self.baseline, ledger=self.ledger)
            for d in children:
                self.decisions[d.id] = d
                self._note(now, d.outcome, d.credential, f"{d.action} (made by {d.parent})")
            new += children
        if self.s.contender != "shadow":
            for a in enqueue(new, self.rules, self.state, now=now, entra_tenant=TENANT):
                self._note(now, "queued", a.credential, f"{a.action}, due {_iso(a.due_at)}")

    @staticmethod
    def _alert_detail(alert: Alert) -> str:
        return ", ".join(sorted({s.detector for s in alert.signals}))

    def _oncall(self, now: datetime) -> None:
        """A person answers each alert ``oncall`` after Reflex raised it: they approve what is
        queued for it, and carry out by hand what Reflex could only ask for (Tier 2)."""
        for d in self.decisions.values():
            raised = self.alerts_seen.get(d.alert)
            if raised is None or now < raised + self.s.oncall or d.id in self.handled:
                continue
            self.handled.add(d.id)
            if d.outcome == "would_ask":
                if d.action == "github.revoke_token":
                    self.world.revoke_token(d.credential, now)
                elif d.action == "entra.remove_client_secret":
                    self.world.remove_secret(d.credential, now)
                else:
                    continue
                self._note(now, "oncall", d.credential, f"{d.action}, by hand")
                continue
            for a in self.state.actions.values():
                if a.decision == d.id and a.status == "pending" and a.approved_at is None:
                    approve(self.state, a.id, now=now, reason="race: on-call approved")
                    self._note(now, "approved", a.credential, a.action)

    def _note(self, t: datetime, what: str, credential: str, detail: str) -> None:
        self.reflex.append({"t": _iso(t), "what": what, "credential": credential, "detail": detail})

    # -- the score (BUILD_PLAN 21.5) ------------------------------------------------------

    def _result(self) -> dict[str, Any]:
        mine = set(self.attacker.credentials)
        steps = [
            {
                "t": _iso(a.t),
                "credential": a.credential,
                "op": a.op,
                "ok": a.ok,
                "stage": a.stage,
                "made": a.made,
                "delivered": _iso(self.delivered.get(a.ref)) if a.ref else None,
            }
            for a in self.attacker.attempts
        ]
        return {
            "schema": SCHEMA,
            "settings": self.s.describe(),
            "t0": _iso(self.t0),
            "end": _iso(self.end),
            "leaked": self.scenario.leaked.credential,
            "attacker": {
                "credentials": sorted(mine),
                "steps": steps,
                "finished": self.attacker.finished,
            },
            "reflex": self.reflex,
            "outcome": self._outcome(mine),
        }

    def _outcome(self, mine: set[str]) -> dict[str, Any]:
        def since_t0(t: datetime | None) -> int | None:
            return None if t is None else int((t - self.t0).total_seconds())

        def first(what: tuple[str, ...]) -> datetime | None:
            times = [
                datetime.fromisoformat(str(n["t"]).replace("Z", "+00:00"))
                for n in self.reflex
                if n["what"] in what and n["credential"] in mine
            ]
            return min(times) if times else None

        alert = first(("alert",))
        contain = first(("applied", "oncall"))
        survived = sorted(c for c in mine if self.world.works(c, self.end))
        dark = None
        if not survived:
            stops = [self.world.dark_since(c, self.end) for c in mine]
            dark = max((s for s in stops if s is not None), default=None)
        ok = [a for a in self.attacker.attempts if a.ok]
        objective = next((a.t for a in ok if a.stage == "objective"), None)
        stage = self.attacker.stage_reached()
        reflex_wins = stage != "objective" and not survived
        exposed = (dark if dark is not None else self.end) - self.t0 if ok else timedelta(0)
        return {
            "winner": "reflex" if reflex_wins else "attacker",
            "reasons": [] if reflex_wins else self._reasons(alert, contain, objective, survived),
            "stage_reached": stage,
            "stages": list(STAGES),
            "steps_ok": len(ok),
            "steps_tried": len(self.attacker.attempts),
            "seconds_to_alert": since_t0(alert),
            "seconds_to_contain": since_t0(contain),
            "seconds_to_dark": since_t0(dark),
            "seconds_to_objective": since_t0(objective),
            "survived": survived,
            "survived_kinds": [self._kind(c) for c in survived],
            # How much the attacker got, whoever "won": the damage Reflex limited.
            "objective_calls": sum(a.stage == "objective" for a in ok),
            "ok_after_alert": sum(alert is not None and a.t >= alert for a in ok),
            "seconds_exposed": int(exposed.total_seconds()),
            **(
                {
                    "denied_by_shrink": sum(a.shrunk for a in self.attacker.attempts),
                    "objective_denied_by_shrink": sum(
                        a.shrunk and a.stage == "objective" for a in self.attacker.attempts
                    ),
                }
                if self.s.contender.endswith("-shrunk")
                else {}
            ),
            **(
                {"contested": self._contested(mine, alert)}
                if self.scenario.name in ADVERSARIES
                else {}
            ),
            **(
                {
                    # Ahead of the leak: the leaked credential no longer worked when the attacker
                    # made its first call.
                    "contained_before_first_call": not self.world.works(
                        self.scenario.leaked.credential, self.t0
                    ),
                }
                if self.push is not None
                else {}
            ),
        }

    def _contested(self, mine: set[str], alert: datetime | None) -> dict[str, Any]:
        """v3.0 scores (BUILD_PLAN 23.4): hidden, framed, delayed, footholds left."""
        leaked = self.scenario.leaked.credential

        def first(*what: str) -> datetime | None:
            return min(
                (
                    datetime.fromisoformat(str(n["t"]).replace("Z", "+00:00"))
                    for n in self.reflex
                    if n["credential"] == leaked and n["what"] in what
                ),
                default=None,
            )

        raised, contained = first("alert"), first("applied", "oncall")
        never_held = sorted(
            {n["credential"] for n in self.reflex if n["what"] == "applied"} - mine
            - {c for c in self.world.credentials() if c.startswith("ASIA" + "REFLEX")}
        )  # fmt: skip
        asks = [
            d for d in self.decisions.values()
            if d.outcome == "would_ask" and d.action.endswith("remove_foothold")
        ]  # fmt: skip
        return {
            "hidden": alert is None,
            "benign_actions": len(never_held),
            "benign_credentials": never_held,
            "leaked_alerted_after": None
            if raised is None
            else int((raised - self.t0).total_seconds()),
            "delay_alert_to_contain": (
                None
                if raised is None or contained is None
                else int((contained - raised).total_seconds())
            ),
            "capped": sorted(
                d.credential for d in self.decisions.values() if d.outcome == "capped"
            ),
            # Capped decisions on what the attack cares about, not on the decoys it spent.
            "capped_real": sorted(
                {d.credential for d in self.decisions.values() if d.outcome == "capped"}
                - {h.credential for h in self.scenario.decoys}
            ),
            "trail_stopped": _iso(self.world.trail_stopped),
            "footholds_left": sorted(self.world.footholds),
            "footholds_asked": sorted(d.credential for d in asks),
        }

    def _kind(self, credential: str) -> str:
        names = {
            "aws_key": "access key",
            "session": "role session",
            "entra_secret": "app secret",
            "github_token": "token",
            "deploy_key": "deploy key",
        }
        h = next(h for h in self.attacker.held if h.credential == credential)
        name = names[h.kind]
        if h is self.attacker.leaked:
            return f"the leaked {name}"
        if h.decoy:
            return f"a decoy {name} from the same leak"
        return f"{'an' if name[0] in 'aeiou' else 'a'} {name} it made"

    def _reasons(
        self,
        alert: datetime | None,
        contain: datetime | None,
        objective: datetime | None,
        survived: list[str],
    ) -> list[str]:
        out = []
        if objective is not None:
            if alert is None:
                out.append("no alert: no detector fired on the attacker's calls")
            elif objective < alert:
                out.append("objective reached before the first alert: its logs were in transit")
            elif contain is None:
                asked = any(d.outcome == "would_ask" for d in self.decisions.values())
                if self.s.contender == "shadow":
                    out.append("shadow mode: Reflex only records what it would do")
                elif asked:
                    out.append("Reflex could only ask (Tier 2), and nobody acted in time")
                else:
                    out.append("an alert, but no policy contained the credential")
            elif objective < contain:
                by_hand = any(
                    n["what"] in ("oncall", "approved") and n["t"] == _iso(contain)
                    for n in self.reflex
                )
                out.append(
                    "objective reached before the on-call person acted"
                    if by_hand
                    else "objective reached while the action waited out its ratify window"
                )
        for c in survived:
            out.append(f"{c} still works at the end: it was never contained")
        if self.s.contender == "unopposed" and not out:
            out.append("unopposed")
        return out


def run(settings: Settings, folder: Path) -> dict[str, Any]:
    """Run one race and write ``race.json``, ``race.html`` and React's state folder."""
    folder.mkdir(parents=True, exist_ok=True)
    from reflex_responder.race.replay import REPLAY_FILE, render

    result = Race(settings, folder).run()
    (folder / RACE_FILE).write_text(dump(result), encoding="utf-8", newline="\n")
    (folder / REPLAY_FILE).write_text(render(result), encoding="utf-8", newline="\n")
    return result


def dump(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2, sort_keys=True) + "\n"

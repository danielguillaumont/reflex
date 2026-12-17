"""Sense detectors (BUILD_PLAN 17.3). Each is a pure function: events, baseline and config in,
signals out. ``events`` are the window's events, oldest first, Reflex's own calls removed."""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from functools import cache
from typing import Any

from reflex_responder.models import Event, Result, Severity
from reflex_responder.sense.baseline import Baseline, CredentialBaseline, explores, service
from reflex_responder.sense.inputs import HoneyList, Leak, LeakReport
from reflex_responder.sense.logs import (
    Exposure,
    Foothold,
    Impairment,
    Issuance,
    SecretRead,
    WorkflowRun,
)
from reflex_responder.sense.networks import KnownNetworks
from reflex_responder.sense.salesforce import APP_PREFIX, Pull
from reflex_responder.sense.signals import Signal, evidence, networks, when
from reflex_responder.sessions import signins as people_logs
from reflex_responder.text import defanged
from reflex_responder.timeline import DEFAULT as DEFAULT_OWN
from reflex_responder.timeline import Responders, posing
from reflex_responder.trust import github as gh
from reflex_responder.trust.exchanges import Exchange
from reflex_responder.trust.oidc import OidcConfig

HONEY = "RFX-S-001"
LEAK = "RFX-S-002"
BURST = "RFX-S-003"
SESSION = "RFX-S-004"
AI_SPEND = "RFX-S-005"
WORKLOAD = "RFX-S-006"
EXPOSED = "RFX-S-007"
SWEEP = "RFX-S-008"
POSING = "RFX-S-009"
IMPAIRED = "RFX-S-010"
FOOTHOLD = "RFX-S-011"
FAN_OUT = "RFX-S-012"
SPREADING = "RFX-S-013"
MASS_EXPOSURE = "RFX-S-014"
BULK_PULL = "RFX-S-015"
INTEGRATION_SWEEP = "RFX-S-016"
AGENT_RUN = "RFX-S-017"
SECRET_HARVEST = "RFX-S-018"  # noqa: S105 - a detector ID
PHISHED_SIGNIN = "RFX-S-019"
PERSON_FOOTHOLD = "RFX-S-020"
NEW_SUBJECT = "RFX-S-021"
OFF_RUNNERS = "RFX-S-022"
# The detectors v0.2 to v1.0 shipped. Published v0.3 and v1.0 results replay with these.
UP_TO_V1 = frozenset({HONEY, LEAK, BURST, SESSION, AI_SPEND, WORKLOAD})
UP_TO_V2 = UP_TO_V1 | {EXPOSED, SWEEP}

# A workload identity needs this many earlier sign-ins before a new network means anything.
WORKLOAD_MIN_HISTORY = 3

BURST_GAP = timedelta(seconds=5)
BURST_MIN = 5
# v0.3 tuning (seeds 1 to 5, docs/results-v0.3.md):
# A credential seen on at least this many networks roams (a hosted runner pool, a person on
# the move), so a new network alone is no novelty for it.
ROAMER_NETWORKS = 5
# A burst is high severity only when it does something new as well as coming from somewhere new:
# a service the credential never used, or enough of its calls denied (recon): at least this many
# and this share. Working credentials see the odd denial too.
BURST_DENIED_MIN = 3
BURST_DENIED_SHARE = 0.25


def by_credential(events: list[Event]) -> dict[str, list[Event]]:
    out: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.credential_id:
            out[e.credential_id].append(e)
    return out


def _calls(n: int) -> str:
    return f"{n} call" + ("" if n == 1 else "s")


def _principal(evs: list[Event]) -> str | None:
    return next((e.principal for e in evs if e.principal), None)


# -- RFX-S-001 Honey touch --------------------------------------------------------------------


def honey_touch(events: list[Event], honey: HoneyList) -> list[Signal]:
    out = []
    for cred, evs in by_credential(events).items():
        hits = [e for e in evs if honey.matches(cred, e.principal)]
        if not hits:
            continue
        first = hits[0]
        nets = networks(hits)
        out.append(
            Signal(
                detector=HONEY,
                title="Decoy credential used",
                credential=cred,
                principal=_principal(hits),
                source=first.source,
                time=first.time,
                severity=Severity.CRITICAL,
                reason=(
                    f"A decoy credential with no legitimate use made {_calls(len(hits))}, "
                    f"starting {when(first.time)} from {', '.join(nets) or 'an unknown network'}."
                ),
                evidence=evidence(hits),
                first_event=first.time,
                networks=nets,
            )
        )
    return out


# -- RFX-S-002 Known leak used ----------------------------------------------------------------


def known_leak(events: list[Event], leaks: LeakReport) -> list[Signal]:
    found = leaks.by_credential()
    out = []
    for cred, evs in by_credential(events).items():
        leak = found.get(cred)
        if leak is None:
            continue
        after = [e for e in evs if leak.found_at is None or e.time >= leak.found_at]
        if not after:
            continue
        first = after[0]
        since = f"committed {when(leak.found_at)}" if leak.found_at else "date unknown"
        nets = networks(after)
        out.append(
            Signal(
                detector=LEAK,
                title="Leaked credential used",
                credential=cred,
                principal=_principal(after),
                source=first.source,
                time=first.time,
                severity=Severity.CRITICAL,
                reason=(
                    f"{leak.scanner} found this credential in {leak.where} ({since}); it made "
                    f"{_calls(len(after))} after that, the first at {when(first.time)} from "
                    f"{', '.join(nets) or 'an unknown network'}."
                ),
                evidence=evidence(after),
                first_event=first.time,
                exposed_at=leak.found_at,
                networks=nets,
            )
        )
    return out


# -- RFX-S-008 Recon sweep at any speed (v2.0) -------------------------------------------------

# Tuned on dev seeds 1 to 10 (never on held-out 111 to 120): see docs/results-v2.0.md.
SWEEP_AWS_MIN = 5  # discovery actions the credential never called before
SWEEP_AWS_SERVICES = 3  # spread over at least this many services
SWEEP_GITHUB_MIN = 5  # repositories the token never read before
SWEEP_SPAN = timedelta(hours=24)


def recon_sweep(
    window: list[Event], baseline: Baseline, ranges: KnownNetworks | None = None
) -> list[Signal]:
    """A credential looks around an account it never looked around before: at least 5 AWS
    discovery actions across 3 services, or 5 GitHub repositories, that it never called or read,
    within 24 hours, at any pace. The burst rule (RFX-S-003) needs machine speed; this one
    catches a human, or an agent told to go slow. High when it also comes from a network the
    credential never used before. A credential with no history is judged too, but stays medium:
    there is nothing to compare its network to, and a new person's first day looks the same
    (held-out seed 113; see docs/results-v2.0.md)."""
    groups: dict[str, list[Event]] = defaultdict(list)
    for e in window:
        if e.credential_id and not e.responder and explores(e) is not None:
            groups[e.credential_id].append(e)
    out = []
    for cred, evs in sorted(groups.items()):
        known = baseline.get(cred) or (
            baseline.role_sessions(evs[0].principal) if cred.startswith("ASIA") else None
        )
        seen = set(known.explored) if known else set()
        github = evs[0].source.startswith("github")
        need = SWEEP_GITHUB_MIN if github else SWEEP_AWS_MIN
        first: dict[str, Event] = {}
        for e in sorted(evs, key=lambda e: e.time):
            x = explores(e)
            if x is None or x in seen or x in first:
                continue
            first[x] = e
            new = [f for f in first.values() if e.time - f.time <= SWEEP_SPAN]
            spread = len({service(f) for f in new})
            if len(new) < need or (not github and spread < SWEEP_AWS_SERVICES):
                continue
            nets = {f.ip for f in new if f.ip}
            if known is not None:
                strange = {n for n in nets if not known.knows_network(n)}
            else:
                strange = set(nets)
            if ranges is not None:
                strange = {n for n in strange if not ranges.covers(n, e.principal)}
            what = (
                f"{len(new)} repositories it never read"
                if github
                else f"{len(new)} discovery calls it never made, across {spread} services"
            )
            history = "a credential with no history" if known is None else "this credential"
            out.append(
                Signal(
                    detector=SWEEP,
                    title="Recon sweep",
                    credential=cred,
                    principal=e.principal,
                    source=e.source,
                    time=e.time,
                    severity=Severity.HIGH if strange and known else Severity.MEDIUM,
                    reason=(
                        f"{history.capitalize()} made {what} in "
                        f"{_span(e.time - new[0].time)}"
                        + (
                            f", from {', '.join(sorted(strange))}, new to it"
                            if strange and known
                            else ""
                        )
                        + ". Someone is learning the account."
                    ),
                    evidence=evidence(new),
                    first_event=new[0].time,
                    networks=sorted(nets),
                )
            )
            break
    return out


def _span(t: timedelta) -> str:
    minutes = int(t.total_seconds() // 60)
    if minutes < 2:
        return f"{int(t.total_seconds())} seconds"
    if minutes < 120:
        return f"{minutes} minutes"
    return f"{minutes // 60} hours"


# -- RFX-S-007 Credential reported exposed (v2.0) ---------------------------------------------


def _user_key(arn: str | None) -> tuple[str, str] | None:
    """(account, user name) of an IAM user ARN, ignoring any path."""
    if not arn or ":user/" not in arn:
        return None
    head, _, rest = arn.partition(":user/")
    parts = head.split(":")
    return (parts[4] if len(parts) > 4 else "", rest.rsplit("/", 1)[-1])


def reported_exposed(
    window: list[Event],
    baseline: Baseline,
    exposures: list[Exposure],
    *,
    since: datetime | None = None,
) -> list[Signal]:
    """A provider reported the credential exposed: GitHub secret scanning in a public place, AWS
    Health, or AWS attaching its quarantine policy. It fires on the report, before any use: the
    one signal that can beat a fast attacker to the key. A report naming only an IAM user covers
    every access key of that user seen in the logs."""
    keys_of: dict[tuple[str, str], set[str]] = defaultdict(set)
    principal_of: dict[str, str] = {}
    sources = [(e.credential_id, e.principal) for e in window if e.credential_id]
    sources += [(c.credential, c.principal) for c in baseline.credentials.values()]
    for cred, principal in sources:
        if cred and principal:
            principal_of.setdefault(cred, principal)
            if cred.startswith("AKIA") and (user := _user_key(principal)) is not None:
                keys_of[user].add(cred)
    first: dict[str, tuple[Exposure, list[str]]] = {}
    for x in sorted(exposures, key=lambda x: x.at):
        if since is not None and x.at < since:
            continue
        creds = {x.credential} if x.credential else set()
        if not creds and (user := _user_key(x.principal)) is not None:
            creds = keys_of.get(user, set())
        for cred in creds:
            if cred in first and x.confirmed and not first[cred][0].confirmed:
                first[cred] = (x, [x.by, *first[cred][1]])  # the provider's own report leads
            elif cred in first:
                first[cred][1].append(x.by)
            else:
                first[cred] = (x, [x.by])
    out = []
    for cred, (x, by) in sorted(first.items(), key=lambda kv: (kv[1][0].at, kv[0])):
        aws = cred.startswith(("AKIA", "ASIA"))
        where = f" ({x.where})" if x.where else ""
        also = f"; also {', '.join(sorted(set(by[1:]) - {by[0]}))}" if len(set(by)) > 1 else ""
        if x.credential is None:
            also += "; the report names the user, not the key, so every key of the user is covered"
        doubt = (
            ""
            if x.confirmed
            else " The report didn't come from the provider: check who made it before acting, "
            "because anyone allowed to attach the policy can make one."
        )
        out.append(
            Signal(
                detector=EXPOSED,
                title="Credential reported exposed",
                credential=cred,
                principal=principal_of.get(cred) or x.principal,
                source="cloudtrail" if aws else "github:audit-log",
                time=x.at,
                severity=Severity.CRITICAL if x.confirmed else Severity.HIGH,
                reason=(
                    f"{by[0]} reported this credential exposed{where} at {when(x.at)}{also}."
                    + (" Nothing has to use it first: switch it off now." if x.confirmed else doubt)
                ),
                evidence=[],
                first_event=x.at,
                exposed_at=x.at,
            )
        )
    return out


# -- RFX-S-003 Machine-speed burst from a new place -------------------------------------------


def bursts(evs: list[Event]) -> list[list[Event]]:
    """Runs of at least BURST_MIN calls from one network, each at most BURST_GAP after the last."""
    groups: list[list[Event]] = []
    for e in evs:
        last = groups[-1][-1] if groups else None
        if last is not None and e.ip == last.ip and e.time - last.time <= BURST_GAP:
            groups[-1].append(e)
        else:
            groups.append([e])
    return [g for g in groups if len(g) >= BURST_MIN]


def known_networks(cred: str, baseline: Baseline, issued: dict[str, Issuance]) -> set[str]:
    """Where a credential is expected: its own history, the network a session was issued to,
    and its parent key's history. A fresh CI session has no history of its own."""
    nets = set(known.networks) if (known := baseline.get(cred)) else set()
    made = issued.get(cred)
    if made is not None:
        if made.ip:
            nets.add(made.ip)
        if parent := baseline.get(made.parent):
            nets.update(parent.networks)
    return nets


def new_place_burst(
    events: list[Event],
    baseline: Baseline,
    issued: dict[str, Issuance] | None = None,
    ranges: KnownNetworks | None = None,
) -> list[Signal]:
    issued = issued or {}
    ranges = ranges or KnownNetworks()
    out = []
    for cred, evs in by_credential(events).items():
        known = baseline.get(cred)
        nets = known_networks(cred, baseline, issued)
        fresh_session = known is None and cred in issued
        principal = _principal(evs) or (known.principal if known else None)
        role = None
        if known is None and cred not in issued:
            # A session whose issuing record isn't here (yet: CloudTrail delivers each record on
            # its own, minutes apart) is judged by its role's earlier sessions (v1.0, found by
            # the race). With no such history it is still a credential with no history.
            role = baseline.role_sessions(principal)
            if role is not None:
                known, nets = role, set(role.networks)
        for g in bursts(evs):
            ip = g[0].ip
            agents = {e.user_agent for e in g if e.user_agent}
            new_net = ip is not None and ip not in nets and not ranges.covers(ip, principal)
            new_agents = (
                []  # a session issued in these logs has no agent history to compare against
                if fresh_session
                else sorted(a for a in agents if not (known and known.knows_agent(a)))
            )
            seconds = max((g[-1].time - g[0].time).total_seconds(), 1.0)
            denied = sum(e.result is Result.DENIED for e in g)
            services = sorted({service(e) for e in g})
            new_services = [s for s in services if known and s not in known.services]
            recon = denied >= max(BURST_DENIED_MIN, BURST_DENIED_SHARE * len(g))
            roams = len(nets) >= ROAMER_NETWORKS
            if new_net and roams and not (new_agents or new_services or recon):
                new_net = False  # a roaming credential doing its usual work from another address
            if not new_net and not new_agents:
                continue  # a fast run from a known place: CI doing its job
            novelty = []
            if new_net:
                novelty.append(f"{ip} was never seen for this credential")
            if new_agents:
                novelty.append(f"new user agent {new_agents[0]!r}")
            if known is None and not fresh_session:
                novelty = ["the credential has no history in these logs"]
            elif role is not None and new_net:
                novelty[0] = f"{ip} was never seen for this role's sessions"
            if new_services:
                novelty.append(f"new service(s) {', '.join(new_services)}")
            # Only a burst that also does something new is worth switching a key off for.
            severity = Severity.HIGH if new_services or recon else Severity.MEDIUM
            out.append(
                Signal(
                    detector=BURST,
                    title="Machine-speed burst from a new place",
                    credential=cred,
                    principal=_principal(g),
                    source=g[0].source,
                    time=g[BURST_MIN - 1].time,
                    severity=severity,
                    reason=(
                        f"{_calls(len(g))} in {seconds:.0f} s from {ip or 'an unknown network'} "
                        f"({len(g) / seconds:.1f} per second) across {len(services)} service(s), "
                        f"{denied} denied; {'; '.join(novelty)}."
                    ),
                    evidence=evidence(g),
                    first_event=g[0].time,
                    networks=[ip] if ip else [],
                )
            )
    return out


# -- RFX-S-004 Session used from elsewhere ----------------------------------------------------


def is_ip(value: str | None) -> bool:
    """CloudTrail writes a service name ("ec2.amazonaws.com") instead of an address when an AWS
    service made the call; those can't be compared."""
    try:
        ipaddress.ip_address(value or "")
    except ValueError:
        return False
    return True


def session_elsewhere(events: list[Event], issued: dict[str, Issuance]) -> list[Signal]:
    out = []
    for cred, evs in by_credential(events).items():
        made = issued.get(cred)
        if not cred.startswith("ASIA") or made is None or not is_ip(made.ip):
            continue
        elsewhere = [e for e in evs if is_ip(e.ip) and e.ip != made.ip]
        if not elsewhere:
            continue
        first = elsewhere[0]
        nets = networks(elsewhere)
        role = f" for {made.role_arn}" if made.role_arn else ""
        out.append(
            Signal(
                detector=SESSION,
                title="Session used from elsewhere",
                credential=cred,
                principal=_principal(elsewhere),
                source=first.source,
                time=first.time,
                severity=Severity.HIGH,
                reason=(
                    f"This temporary key was issued by {made.op}{role} to {made.ip} at "
                    f"{when(made.at)}, then used from {', '.join(nets)} "
                    f"({_calls(len(elsewhere))}, the first at {when(first.time)})."
                ),
                evidence=evidence(elsewhere),
                first_event=first.time,
                networks=nets,
            )
        )
    return out


# -- RFX-S-005 AI model spend ----------------------------------------------------------------

# Checked 2026-12-11 against the Bedrock CloudTrail page:
# https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html
# The first four are management events (in every trail). The rest are data events: a trail
# records them only with a data-event selector, so their absence is a gap, not "no use".
# bedrock-mantle (the OpenAI- and Anthropic-compatible endpoint) logs all inference as the data
# event CreateInference: https://docs.aws.amazon.com/bedrock/latest/userguide/logging-cloudtrail-mantle.html
AI_INVOKE = {
    "bedrock:InvokeModel",
    "bedrock:InvokeModelWithResponseStream",
    "bedrock:Converse",
    "bedrock:ConverseStream",
    "bedrock:InvokeModelWithBidirectionalStream",
    "bedrock:StartAsyncInvoke",
    "bedrock-mantle:CreateInference",
}
# Looking around before spending: all documented Bedrock management events.
AI_RECON = {
    "bedrock:ListFoundationModels",
    "bedrock:GetFoundationModel",
    "bedrock:GetFoundationModelAvailability",
    "bedrock:ListFoundationModelAgreementOffers",
    "bedrock:GetUseCaseForModelAccess",
    "bedrock:GetModelInvocationLoggingConfiguration",
    "bedrock:ListInferenceProfiles",
    "bedrock-mantle:ListModels",
}
# Turning model access on, or prompt logging off. Each is enough on its own.
AI_ENABLE = {
    "bedrock:PutUseCaseForModelAccess",
    "bedrock:CreateFoundationModelAgreement",
    # TODO(verify): an IAM action, not a documented API operation; LLMjacking research (Sysdig,
    # Permiso, Elastic) reports it in CloudTrail.
    "bedrock:PutFoundationModelEntitlement",
    "bedrock:DeleteModelInvocationLoggingConfiguration",
}
AI_RECON_MIN = 2  # distinct look-around calls before recon alone is a signal
AI_LOGGING_CHECK = "bedrock:GetModelInvocationLoggingConfiguration"


def _uses_bedrock(services: list[str]) -> bool:
    return "bedrock" in services or "bedrock-mantle" in services


def agent_family(agent: str) -> str:
    """A user agent without its version numbers: "aws-cli/2.22.0 Python/3.12.6 Windows/11"
    becomes "aws-cli Python Windows", so a tool upgrade isn't a new tool."""
    return " ".join(part.split("/", 1)[0] for part in agent.split())


def _knows_family(known: CredentialBaseline, agent: str) -> bool:
    family = agent_family(agent)
    return any(agent_family(a) == family for a in known.agents)


def ai_spend(events: list[Event], baseline: Baseline) -> list[Signal]:
    """A credential with no Bedrock history starts invoking models, enabling model access or
    turning off prompt logging (LLMjacking). Models are invoked at human speed, so the burst
    rule alone misses it."""
    out = []
    for cred, evs in by_credential(events).items():
        known = baseline.get(cred)
        if known is not None and _uses_bedrock(known.services):
            continue
        ai = [e for e in evs if e.action in AI_INVOKE | AI_RECON | AI_ENABLE]
        invokes = [e for e in ai if e.action in AI_INVOKE]
        enables = sorted({e.action.split(":", 1)[1] for e in ai if e.action in AI_ENABLE})
        recon = sorted({e.action.split(":", 1)[1] for e in ai if e.action in AI_RECON})
        if not invokes and not enables and len(recon) < AI_RECON_MIN:
            continue
        first = ai[0]
        nets = networks(ai)
        failed = sum(e.result is not Result.SUCCESS for e in invokes)
        parts = [f"{_calls(len(invokes))} to invoke a model ({failed} failed)"]
        if enables:
            parts.append(f"changed model access or logging: {', '.join(enables)}")
        if recon:
            parts.append(f"looked around: {', '.join(recon)}")
        history = (
            f"no Bedrock use in its {known.events} earlier calls"
            if known
            else "no history in these logs"
        )
        logging_off = "DeleteModelInvocationLoggingConfiguration" in enables
        # LLMjacking research (Sysdig, Permiso) describes thieves checking whether prompts are
        # logged, turning model access on, and probing with invocations that fail. The owner
        # starting on Bedrock does none of that, from its usual network or its usual tooling.
        abuse = bool(enables) or failed > 0 or AI_LOGGING_CHECK in {e.action for e in ai}
        new_place = not known or any(not known.knows_network(e.ip) for e in ai if e.ip)
        new_tool = not known or any(
            not _knows_family(known, e.user_agent) for e in ai if e.user_agent
        )
        if logging_off:
            severity = Severity.CRITICAL
        elif abuse or (new_place and new_tool):
            severity = Severity.HIGH
        else:
            severity = Severity.MEDIUM
            parts.append(
                "no sign of abuse, and "
                + ("a user agent family" if new_place else "a network")
                + " it already used"
            )
        out.append(
            Signal(
                detector=AI_SPEND,
                title="AI model use by a credential that never used it",
                credential=cred,
                principal=_principal(ai),
                source=first.source,
                time=first.time,
                severity=severity,
                reason=(
                    f"From {', '.join(nets) or 'an unknown network'} starting {when(first.time)}: "
                    f"{'; '.join(parts)}. The credential had {history}."
                ),
                evidence=evidence(ai),
                first_event=first.time,
                networks=nets,
            )
        )
    return out


# -- RFX-S-006 Workload identity signs in from a new network -----------------------------------


def workload_new_network(
    events: list[Event], baseline: Baseline, ranges: KnownNetworks | None = None
) -> list[Signal]:
    """Apps (Entra service principals) sign in from fixed infrastructure, so a sign-in from a
    network an established secret never used is worth a look, even at human speed. People and
    AWS keys roam too much for this rule; it's for workload identities only."""
    ranges = ranges or KnownNetworks()
    out = []
    for cred, evs in by_credential(events).items():
        known = baseline.get(cred)
        if known is None or known.events < WORKLOAD_MIN_HISTORY:
            continue
        new = [
            e
            for e in evs
            if e.source == "entra:signIns"
            and e.ip
            and not known.knows_network(e.ip)
            and not ranges.covers(e.ip, e.principal or known.principal)
        ]
        if not new:
            continue
        first = new[0]
        nets = networks(new)
        ok = sum(e.result is Result.SUCCESS for e in new)
        out.append(
            Signal(
                detector=WORKLOAD,
                title="App signed in from a new network",
                credential=cred,
                principal=_principal(new),
                source=first.source,
                time=first.time,
                severity=Severity.MEDIUM,
                reason=(
                    f"This app secret signed in {len(new)} time(s) ({ok} succeeded) from "
                    f"{', '.join(nets)}, never seen in its {known.events} earlier sign-ins from "
                    f"{', '.join(known.networks) or 'no recorded network'}; the first at "
                    f"{when(first.time)}."
                ),
                evidence=evidence(new),
                first_event=first.time,
                networks=nets,
            )
        )
    return out


# -- RFX-S-009 Posing as Reflex (v3.0) ---------------------------------------------------------


def posing_as_reflex(window: list[Event], own: Responders = DEFAULT_OWN) -> list[Signal]:
    """Calls carrying Reflex's user agent from an identity that isn't Reflex's. Until v3.0 Reflex
    set such calls aside unread; its user agent is public, so an attacker could hide behind it.
    One call is high (Reflex's own ``heal verify --probe`` retest with the old secret looks like
    this, and its ledger says so); more than one is critical."""
    out = []
    for cred, evs in by_credential([e for e in window if posing(e, own)]).items():
        who = evs[0].principal or "an unknown identity"
        n = len(evs)
        out.append(
            Signal(
                detector=POSING,
                title="Posing as Reflex",
                credential=cred,
                principal=evs[0].principal,
                source=evs[0].source,
                time=evs[0].time,
                severity=Severity.CRITICAL if n > 1 else Severity.HIGH,
                reason=(
                    f"{n} call(s) carry Reflex's user agent but come from {who}, not from one of "
                    "Reflex's identities (ReflexReadOnly, ReflexContain or --responder). "
                    + (
                        "If `reflex heal verify --probe` ran then, this is its retest: its ledger "
                        "shows it."
                        if n == 1
                        else "Reflex makes one retest at most: this is someone hiding behind it."
                    )
                ),
                evidence=evidence(evs),
                first_event=evs[0].time,
                networks=networks(evs),
            )
        )
    return out


# -- RFX-S-010 Defences impaired (v3.0) --------------------------------------------------------

# Services whose earlier use by the same credential makes a change look like administration.
ADMIN_SERVICES = frozenset({"cloudtrail", "guardduty", "config", "securityhub"})
# GitHub audit log actions that turn a defence off.
# TODO(verify): action names in GitHub's audit log event reference.
GITHUB_IMPAIRS = {
    "secret_scanning.disable": "turned secret scanning off",
    "secret_scanning_push_protection.disable": "turned push protection off",
    "repository_secret_scanning.disable": "turned secret scanning off for a repository",
    "repository_secret_scanning_push_protection.disable": "turned push protection off for a repo",
    "audit_log_streaming.destroy": "deleted an audit log stream",
    "audit_log_streaming.update": "changed an audit log stream",
}


def defences_impaired(
    impairments: list[Impairment],
    baseline: Baseline,
    trail_buckets: set[str],
    *,
    since: datetime | None = None,
) -> list[Signal]:
    """A credential turns logging or detection off or down: stops or edits a trail, deletes
    GuardDuty or gives it a trusted IP list, stops AWS Config, turns off model invocation
    logging, or changes a trail's bucket so delivery stops or the logs expire. Attackers do
    this first so the rest goes unseen (docs/landscape-v3.md). Whatever follows is a gap."""
    hits = [
        x
        for x in impairments
        if (since is None or x.at >= since) and (x.bucket is None or x.bucket in trail_buckets)
    ]
    by_cred: dict[str, list[Impairment]] = defaultdict(list)
    for x in sorted(hits, key=lambda x: (x.at, x.raw_ref or "")):
        by_cred[x.credential].append(x)
    out = []
    for cred, xs in by_cred.items():
        known = baseline.get(cred)
        done = [x for x in xs if x.ok]
        admin = known is not None and {x.action.split(":", 1)[0] for x in xs} <= (
            set(known.services) & ADMIN_SERVICES
        )
        severity = Severity.CRITICAL if done and not admin else Severity.HIGH
        what = sorted({x.what for x in done}) or sorted({f"tried to {x.what} (denied)" for x in xs})
        habit = (
            " The credential administered these services before, so it may be routine: confirm "
            "with its owner."
            if admin
            else ""
        )
        out.append(
            Signal(
                detector=IMPAIRED,
                title="Defences impaired",
                credential=cred,
                principal=xs[0].principal,
                source="cloudtrail",
                time=xs[0].at,
                severity=severity,
                reason=(
                    f"{xs[0].principal or cred} {'; '.join(what)} ({len(xs)} call(s) from "
                    f"{when(xs[0].at)}). From here on, missing logs or findings are a gap, not "
                    f"quiet.{habit}"
                ),
                evidence=[x.raw_ref for x in xs if x.raw_ref][:MAX_EVIDENCE_IMPAIR],
                first_event=xs[0].at,
                networks=sorted({x.ip for x in xs if x.ip}),
            )
        )
    return out


MAX_EVIDENCE_IMPAIR = 20


def github_defences_impaired(window: list[Event]) -> list[Signal]:
    """The GitHub side of ``RFX-S-010``: secret scanning, push protection or audit log streaming
    turned off with a token."""
    out = []
    hits = [e for e in window if e.action.split(":", 1)[-1] in GITHUB_IMPAIRS]
    for cred, evs in by_credential(hits).items():
        what = sorted({GITHUB_IMPAIRS[e.action.split(":", 1)[-1]] for e in evs})
        out.append(
            Signal(
                detector=IMPAIRED,
                title="Defences impaired",
                credential=cred,
                principal=evs[0].principal,
                source=evs[0].source,
                time=evs[0].time,
                severity=Severity.CRITICAL,
                reason=(
                    f"{evs[0].principal or 'The token'} {'; '.join(what)} at {when(evs[0].time)}. "
                    "Leaked secrets pushed from now on may not be reported."
                ),
                evidence=evidence(evs),
                first_event=evs[0].time,
                networks=networks(evs),
            )
        )
    return out


# -- RFX-S-011 Foothold (v3.0) -------------------------------------------------------------------

BURN_SPAN = timedelta(minutes=30)
# Made and unmade within BURN_SPAN by one credential: short-lived identities used and thrown
# away so that none is around for long (GTIG 2026, "burn and rotate").
BURN_PAIRS = {
    "iam:DeleteUser": "iam:CreateUser",
    "iam:DeleteRole": "iam:CreateRole",
    "iam:DeleteLoginProfile": "iam:CreateLoginProfile",
}


def burned(window: list[Event]) -> dict[str, list[str]]:
    """For each credential, what it created and deleted again within ``BURN_SPAN``."""
    made: dict[tuple[str, str, str], datetime] = {}
    out: dict[str, list[str]] = defaultdict(list)
    for e in sorted(window, key=lambda e: e.time):
        if e.credential_id is None or e.target is None or e.result.value != "success":
            continue
        if e.action in BURN_PAIRS.values():
            made[(e.credential_id, e.action, e.target)] = e.time
        elif (create := BURN_PAIRS.get(e.action)) is not None:
            t = made.get((e.credential_id, create, e.target))
            if t is not None and e.time - t <= BURN_SPAN:
                minutes = max(1, int((e.time - t).total_seconds() // 60))
                out[e.credential_id].append(f"{e.target} ({minutes} min)")
    return out


def footholds(
    holds: list[Foothold],
    window: list[Event],
    baseline: Baseline,
    *,
    since: datetime | None = None,
) -> list[Signal]:
    """A credential leaves access behind that outlives it: a new user or console password, a
    changed trust policy, a new identity provider, trust anchor, grant or federated domain, an
    app role or consent, a runner or collaborator. Switching off the leaked key leaves all of
    these working, so each is also a Tier 2 ask through lineage."""
    burn = burned(window)
    by_cred: dict[str, list[Foothold]] = defaultdict(list)
    # A denied attempt left nothing behind; the calls around it are other detectors' business.
    for x in sorted(holds, key=lambda x: (x.at, x.raw_ref or "")):
        if x.ok and (since is None or x.at >= since):
            by_cred[x.credential].append(x)
    for cred in burn:
        by_cred.setdefault(cred, [])
    out = []
    for cred, xs in by_cred.items():
        done = xs
        known = baseline.get(cred)
        services = set(known.services) if known is not None else set()
        new_place = any(x.ip and known is not None and x.ip not in known.networks for x in xs)
        habit = bool(done) and all(x.op.split(":", 1)[0] in services for x in done)
        if burn.get(cred) or (done and (known is None or new_place or not habit)):
            severity = Severity.CRITICAL if burn.get(cred) or new_place else Severity.HIGH
        else:
            severity = Severity.MEDIUM
        parts = [f"{x.what} ({x.target})" for x in done[:5]]
        if len(done) > 5:
            parts.append(f"{len(done) - 5} more")
        if burn.get(cred):
            parts.append("created and deleted again (burn and rotate): " + ", ".join(burn[cred]))
        first = xs[0] if xs else None
        at = first.at if first else min(e.time for e in window if e.credential_id == cred)
        who = (first.principal if first else None) or cred
        out.append(
            Signal(
                detector=FOOTHOLD,
                title="Foothold that outlives the key",
                credential=cred,
                principal=first.principal if first else None,
                source={"aws": "cloudtrail", "entra": "entra:directoryAudits"}.get(
                    first.provider if first else "aws", "github:audit-log"
                ),
                time=at,
                severity=severity,
                reason=(
                    f"{who} {'; '.join(parts)}. Switching the credential off leaves these "
                    "working: each needs removing by a person (Tier 2)."
                    + (
                        " The credential used these services before: confirm with its owner."
                        if severity is Severity.MEDIUM
                        else ""
                    )
                ),
                evidence=[x.raw_ref for x in xs if x.raw_ref][:MAX_EVIDENCE_IMPAIR],
                first_event=at,
                networks=sorted({x.ip for x in xs if x.ip}),
            )
        )
    return out


# -- RFX-S-012 Fan-out (v3.0) ---------------------------------------------------------------------

FAN_OUT_SPAN = timedelta(hours=1)
FAN_OUT_MIN = 5  # distinct new networks in one span, with one tool
FAN_OUT_CRITICAL = 10


@cache
def _net(ip: str) -> str:
    """An address's /24 (IPv4) or /48 (IPv6): neighbouring proxy exits count once."""
    addr = ipaddress.ip_address(ip)
    bits = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network(f"{ip}/{bits}", strict=False))


def fan_out(
    events: list[Event],
    baseline: Baseline,
    issued: dict[str, Issuance] | None = None,
    ranges: KnownNetworks | None = None,
) -> list[Signal]:
    """One credential used from many new networks within an hour, all with one tool: a stolen
    key shared out across a proxy pool or a botnet, each exit making a few calls so no single
    one bursts (distributed abuse, GTIG 2026). A credential that already roams with that tool,
    like a CI key on hosted runners, is left alone."""
    issued = issued or {}
    ranges = ranges or KnownNetworks()
    out = []
    for cred, evs in by_credential(events).items():
        known = baseline.get(cred)
        nets = known_networks(cred, baseline, issued)
        principal = _principal(evs) or (known.principal if known else None)
        by_family: dict[str, list[Event]] = defaultdict(list)
        for e in evs:
            if not is_ip(e.ip) or e.ip in nets or ranges.covers(e.ip, principal):
                continue
            by_family[agent_family(e.user_agent or "")].append(e)
        for family, fam in by_family.items():
            roams = len(nets) >= ROAMER_NETWORKS
            if roams and known is not None and _knows_family(known, family):
                continue  # it roams with this tool already: hosted runners, a laptop
            if len({_net(str(e.ip)) for e in fam}) < FAN_OUT_MIN:
                continue
            start = 0
            hit: list[Event] | None = None
            live: Counter[str] = Counter()
            for end, e in enumerate(fam):
                live[_net(str(e.ip))] += 1
                while e.time - fam[start].time > FAN_OUT_SPAN:
                    gone = _net(str(fam[start].ip))
                    live[gone] -= 1
                    if not live[gone]:
                        del live[gone]
                    start += 1
                if len(live) >= FAN_OUT_MIN:
                    hit = fam[start : end + 1]
                    break
            if hit is None:
                continue
            rest = [e for e in fam if hit[0].time <= e.time <= hit[0].time + FAN_OUT_SPAN]
            count = len({_net(str(e.ip)) for e in rest})
            quiet_before = known is not None and len(known.networks) <= 2
            severity = (
                Severity.CRITICAL
                if count >= FAN_OUT_CRITICAL or (quiet_before and not roams)
                else Severity.HIGH
            )
            history = (
                "the credential has no history in these logs"
                if known is None
                else f"it was used from {len(known.networks)} network(s) before"
            )
            out.append(
                Signal(
                    detector=FAN_OUT,
                    title="Fan-out across many networks",
                    credential=cred,
                    principal=principal,
                    source=hit[0].source,
                    time=hit[-1].time,
                    severity=severity,
                    reason=(
                        f"{_calls(len(rest))} from {count} new network(s) within an hour, all "
                        f"with {family or 'no user agent'!r}; {history}. One key shared out "
                        "across a proxy pool looks like this."
                    ),
                    evidence=evidence(rest),
                    first_event=hit[0].time,
                    networks=sorted({str(e.ip) for e in rest})[:MAX_EVIDENCE_IMPAIR],
                )
            )
    return out


# -- RFX-S-013 Spreading (v5.0) ------------------------------------------------------------------

SPREAD_SPAN = timedelta(hours=1)
SPREAD_MIN = 3  # distinct repositories in one span
SPREAD_CRITICAL = 10
# GitHub audit log actions a worm takes with a stolen token: new repositories to dump into,
# visibility flips, Actions secrets, branch protection out of the way, pushes (streamed audit logs
# only). TODO(verify): every action name against GitHub's audit log event reference.
SPREAD_ACTIONS = {
    "repo.create": "created a repository",
    "repo.access": "changed a repository's visibility",
    "repo.create_actions_secret": "added an Actions secret",
    "repo.update_actions_secret": "changed an Actions secret",
    "protected_branch.destroy": "removed branch protection",
    "protected_branch.policy_override": "pushed past branch protection",
    "git.push": "pushed",
}


def _dumped(evs: list[Event]) -> bool:
    """A repository created and its visibility changed by the same credential."""
    made = {e.target for e in evs if e.action.endswith(":repo.create")}
    return any(e.action.endswith(":repo.access") and e.target in made for e in evs)


def spreading(window: list[Event]) -> list[Signal]:
    """One GitHub credential changing three or more repositories within an hour: what a worm
    does with a token it stole (Shai-Hulud, docs/landscape-v5.md). Creating a repository and
    changing its visibility is how it publishes what it took: critical, even for one."""
    out = []
    hits = [e for e in window if e.action.split(":", 1)[-1] in SPREAD_ACTIONS and e.target]
    for cred, evs in by_credential(hits).items():
        start = 0
        span: list[Event] | None = None
        for end, e in enumerate(evs):
            while e.time - evs[start].time > SPREAD_SPAN:
                start += 1
            window_evs = evs[start : end + 1]
            if len({x.target for x in window_evs}) >= SPREAD_MIN or _dumped(window_evs):
                span = window_evs
                break
        if span is None:
            continue
        rest = [e for e in evs if span[0].time <= e.time <= span[0].time + SPREAD_SPAN]
        repos = sorted({str(e.target) for e in rest})
        ops = {e.action.split(":", 1)[-1] for e in rest}
        dump = _dumped(rest)
        severity = Severity.CRITICAL if dump or len(repos) >= SPREAD_CRITICAL else Severity.HIGH
        what = "; ".join(sorted({SPREAD_ACTIONS[o] for o in ops}))
        shown = ", ".join(repos[:5]) + (f" and {len(repos) - 5} more" if len(repos) > 5 else "")
        out.append(
            Signal(
                detector=SPREADING,
                title="Spreading across repositories",
                credential=cred,
                principal=_principal(rest),
                source=span[0].source,
                time=span[-1].time,
                severity=severity,
                reason=(
                    f"{rest[0].principal or 'The token'} touched {len(repos)} repositories within "
                    f"an hour ({shown}): {what}. "
                    + (
                        "Creating a repository and changing its visibility is how a worm "
                        "publishes what it stole. "
                        if dump
                        else ""
                    )
                    + "If a poisoned action or package is behind it, run reflex outbreak scope."
                ),
                evidence=evidence(rest),
                first_event=span[0].time,
                networks=networks(rest),
            )
        )
    return out


# -- RFX-S-014 Mass exposure (v5.0) --------------------------------------------------------------

MASS_SPAN = timedelta(hours=1)
MASS_MIN = 5  # distinct credentials reported from one place


def _place(where: str) -> str:
    """The repository for a secret scanning alert, the commit for a git finding."""
    if " (alert " in where:
        return where.split(" (alert ", 1)[0]
    if " @ " in where:
        return "commit " + where.rsplit(" @ ", 1)[1]
    return where.rsplit(":", 1)[0]


def mass_exposure(leaks: LeakReport) -> list[Signal]:
    """Five or more credentials reported exposed from one repository or commit within an hour:
    one leak is a mistake; many at once is a dump, or a runner whose secrets were all read.
    Each credential's alert says how many came with it."""
    by_place: dict[str, list[Leak]] = defaultdict(list)
    for leak in leaks.leaks:
        if leak.found_at is not None:
            by_place[_place(leak.where)].append(leak)
    out = []
    for place, found in sorted(by_place.items()):
        found.sort(key=lambda x: (x.found_at or datetime.min.replace(tzinfo=UTC), x.credential))
        start = 0
        group: list[Leak] | None = None
        for end, leak in enumerate(found):
            at = leak.found_at or datetime.min.replace(tzinfo=UTC)
            while at - (found[start].found_at or at) > MASS_SPAN:
                start += 1
            if len({x.credential for x in found[start : end + 1]}) >= MASS_MIN:
                group = found[start:]
                break
        if group is None:
            continue
        first = group[0].found_at or datetime.min.replace(tzinfo=UTC)
        group = [x for x in group if (x.found_at or first) - first <= MASS_SPAN]
        creds = sorted({x.credential for x in group})
        last = max(x.found_at or first for x in group)
        for leak in {x.credential: x for x in group}.values():
            out.append(
                Signal(
                    detector=MASS_EXPOSURE,
                    title="One of many exposed at once",
                    credential=leak.credential,
                    principal=None,
                    source=leak.scanner,
                    time=last,
                    severity=Severity.HIGH,
                    reason=(
                        f"{leak.scanner} reported {len(creds)} credentials exposed in {place} "
                        f"within an hour; this is one. Many at once is a dump or a runner whose "
                        "secrets were all read: treat every one as stolen and run reflex outbreak "
                        "scope to find the rest."
                    ),
                    evidence=[],
                    first_event=first,
                    exposed_at=leak.found_at,
                )
            )
    return out


# -- RFX-S-015 Bulk pull (v6.0) ------------------------------------------------------------------

PULL_SPAN = timedelta(hours=1)
PULL_MIN = 10_000  # rows in an hour before anything is flagged
PULL_FACTOR = 10  # times the most it ever read in an hour before
PULL_CRITICAL = 100_000
PULL_SENSITIVE = frozenset({"User", "Case"})  # people, and what staff paste into support cases


def _hour_max(pulls: list[Pull]) -> int:
    """The most rows read in any one hour, sliding."""
    best, start, total = 0, 0, 0
    for p in pulls:
        total += p.rows
        while p.time - pulls[start].time > PULL_SPAN:
            total -= pulls[start].rows
            start += 1
        best = max(best, total)
    return best


def bulk_pull(pulls: list[Pull], *, since: datetime) -> list[Signal]:
    """One integration reading far more than it ever has: what an attacker holding a vendor's
    token does first (Salesloft Drift, docs/landscape-v6.md). Flags an hour of at least 10,000
    rows that is ten times the integration's busiest hour before the window, or that reads an
    object it never read before. Critical for User or Case, or 100,000 rows."""
    out = []
    by_app: dict[str, list[Pull]] = defaultdict(list)
    for p in pulls:
        by_app[p.credential].append(p)
    for cred, ps in sorted(by_app.items()):
        before = [p for p in ps if p.time < since]
        after = [p for p in ps if p.time >= since]
        usual = _hour_max(before)
        known = {p.entity for p in before}
        start = 0
        span: list[Pull] | None = None
        for end, p in enumerate(after):
            while p.time - after[start].time > PULL_SPAN:
                start += 1
            hour = after[start : end + 1]
            rows = sum(x.rows for x in hour)
            new = {x.entity for x in hour} - known
            if rows >= PULL_MIN and (rows >= PULL_FACTOR * usual or new):
                span = hour
                break
        if span is None:
            continue
        # From the hour that crossed the line to an hour after it did: what a responder reads.
        rest = [p for p in after if span[0].time <= p.time <= span[-1].time + PULL_SPAN]
        rows = sum(p.rows for p in rest)
        per: Counter[str] = Counter()
        for p in rest:
            per[p.entity] += p.rows
        unseen = sorted(set(per) - known)
        sensitive = sorted(set(per) & PULL_SENSITIVE)
        severity = Severity.CRITICAL if sensitive or rows >= PULL_CRITICAL else Severity.HIGH
        objects = ", ".join(f"{e} ({n:,})" for e, n in per.most_common(5))
        history = (
            f"its busiest hour before was {usual:,} rows"
            if before
            else "there is no history for it before the window"
        )
        out.append(
            Signal(
                detector=BULK_PULL,
                title="Integration bulk pull",
                credential=cred,
                principal=next((p.principal for p in rest if p.principal), None),
                source="salesforce",
                time=span[-1].time,
                severity=severity,
                reason=(
                    f"The integration read {rows:,} rows between "
                    f"{rest[0].time.strftime('%H:%M')} and {rest[-1].time.strftime('%H:%M')} UTC "
                    f"on {rest[0].time.strftime('%Y-%m-%d')}: {objects}. "
                    f"{history.capitalize()}"
                    + (f"; it never read {', '.join(unseen)} before" if unseen and before else "")
                    + ". A vendor's stolen token pulls whole objects like this: check the vendor, "
                    "run reflex vendor hunt, and search what it read with reflex vendor loot."
                ),
                evidence=[p.raw_ref for p in rest if p.raw_ref][:50],
                first_event=span[0].time,
                networks=sorted({p.ip for p in rest if p.ip}),
            )
        )
    return out


# -- RFX-S-016 Integration sweep (v6.0) ----------------------------------------------------------

TOKENS_SPAN = timedelta(hours=1)
TOKENS_MIN = 5  # integration tokens first used from one network


def _integration(e: Event) -> str | None:
    """The token an integration event used: an app and the user it acts as. Entra service
    principal sign-ins are one token per app."""
    cred = e.credential_id or ""
    if cred.startswith(APP_PREFIX):
        return f"{cred} as {e.principal or 'unknown user'}"
    if e.source.startswith("entra"):
        return cred
    return None


def integration_sweep(window: list[Event], baseline: Baseline) -> list[Signal]:
    """Many integration tokens first used from the same network within an hour: an attacker
    testing a vendor's stolen tokens in bulk (about 250 Gainsight tokens, docs/landscape-v6.md).
    One signal per swept integration, each saying how many came with it."""
    first: dict[tuple[str, str], Event] = {}
    for e in window:
        token = _integration(e)
        if token is None or not e.ip:
            continue
        known = baseline.get(e.credential_id)
        if known is not None and known.knows_network(e.ip):
            continue
        first.setdefault((token, e.ip), e)
    by_ip: dict[str, list[tuple[str, Event]]] = defaultdict(list)
    for (token, ip), e in first.items():
        by_ip[ip].append((token, e))
    out = []
    for ip, hits in sorted(by_ip.items()):
        hits.sort(key=lambda h: h[1].time)
        start = 0
        span: list[tuple[str, Event]] | None = None
        for end, (_, e) in enumerate(hits):
            while e.time - hits[start][1].time > TOKENS_SPAN:
                start += 1
            if len({t for t, _ in hits[start : end + 1]}) >= TOKENS_MIN:
                span = hits[start : end + 1]
                break
        if span is None:
            continue
        rest = [h for h in hits if span[0][1].time <= h[1].time <= span[0][1].time + TOKENS_SPAN]
        tokens = sorted({t for t, _ in rest})
        by_cred: dict[str, list[Event]] = defaultdict(list)
        for _, e in rest:
            by_cred[str(e.credential_id)].append(e)
        for cred, evs in sorted(by_cred.items()):
            out.append(
                Signal(
                    detector=INTEGRATION_SWEEP,
                    title="Integration tokens swept from one network",
                    credential=cred,
                    principal=_principal(evs),
                    source=evs[0].source,
                    time=span[-1][1].time,
                    severity=Severity.HIGH,
                    reason=(
                        f"{len(tokens)} integration tokens were first used from {ip} within an "
                        f"hour, {len(evs)} of them this integration's. Testing stolen tokens in "
                        "bulk looks like this: block the integration, check its vendor, and run "
                        "reflex vendor hunt."
                    ),
                    evidence=evidence(evs),
                    first_event=span[0][1].time,
                    networks=[ip],
                )
            )
    return out


# -- RFX-S-017 Agent started by an outsider (v7.0) ---------------------------------------------

# Where a held credential's signal comes from: the provider a policy can contain it in. What
# can't be contained (a model key, a fine-grained token) shares one signal per agent, with a
# source no action acts on.
AGENT_SOURCES = {"aws_access_key": "aws:agent-run", "entra_client_secret": "entra:agent-run"}
AGENT_REST = "agent:run"


def _containable(h: dict[str, Any]) -> tuple[str, str] | None:
    if h.get("kind") == "aws_access_key" and str(h.get("credential", "")).startswith("AKIA"):
        return str(h["credential"]), AGENT_SOURCES["aws_access_key"]
    if h.get("kind") == "entra_client_secret" and h.get("principal"):
        return str(h["principal"]), AGENT_SOURCES["entra_client_secret"]
    return None


def agent_outsider(
    runs: list[WorkflowRun], agents: dict[str, Any], members: set[str], *, since: datetime
) -> list[Signal]:
    """A workflow with an injectable agent in it, started by someone who isn't an org member.
    Their text steers the agent, and the agent holds credentials: the comment-and-control
    attacks in docs/landscape-v7.md. A member's run raises nothing; a run with no actor is
    left alone."""
    by_where: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for a in agents.get("agents") or []:
        if a.get("source") == "workflow" and a.get("injectable"):
            by_where[str(a["where"])].append(a)
    hits: dict[str, list[WorkflowRun]] = defaultdict(list)
    found: dict[str, dict[str, Any]] = {}
    for run in runs:
        if run.time < since or run.actor is None or run.actor.lower() in members:
            continue
        for a in by_where.get(f"{run.repo}/{run.path}", []):
            hits[str(a["id"])].append(run)
            found[str(a["id"])] = a
    out = []
    for aid, rs in sorted(hits.items()):
        a = found[aid]
        first = rs[0]
        actors = sorted({str(r.actor) for r in rs})
        target = "pull_request_target" in {r.event for r in rs}
        severity = Severity.HIGH if target or a.get("token") == "write" else Severity.MEDIUM
        held = [h for h in a.get("holds") or [] if h.get("kind") != "github_actions_token"]
        said = (
            f"{len(rs)} run(s) of {a['where']} ({', '.join(sorted({r.event for r in rs}))}) "
            f"were started by {', '.join(actors[:3])}"
            + (" and others" if len(actors) > 3 else "")
            + f", not an org member, from {when(first.time)}. Their text steers the agent"
        )
        rest = []
        for h in held:
            spot = _containable(h)
            if spot is None:
                rest.append(str(h.get("label") or h.get("kind")))
                continue
            cred, source = spot
            out.append(
                Signal(
                    detector=AGENT_RUN,
                    title="Agent started by an outsider",
                    credential=cred,
                    principal=h.get("principal"),
                    source=source,
                    time=first.time,
                    severity=severity,
                    reason=f"{said}, and it holds {h.get('label')}. Check what the run did; "
                    "if it was steered, the credential is exposed.",
                    evidence=[r.raw_ref for r in rs][:50],
                    first_event=first.time,
                )
            )
        if rest or a.get("token") == "write":
            what = ", ".join(rest) or "a write token"
            out.append(
                Signal(
                    detector=AGENT_RUN,
                    title="Agent started by an outsider",
                    credential=aid,
                    source=AGENT_REST,
                    time=first.time,
                    severity=severity,
                    reason=f"{said}, and it holds {what}. Read the run's log, then run reflex "
                    "agents scope.",
                    evidence=[r.raw_ref for r in rs][:50],
                    first_event=first.time,
                )
            )
    return out


# -- RFX-S-018 Secret harvest (v7.0) -----------------------------------------------------------

HARVEST_SPAN = timedelta(hours=1)
HARVEST_MIN = 5  # distinct secrets read within the span
HARVEST_NEW = 3  # of them never read by this credential before
HARVEST_CRITICAL = 10


def secret_harvest(reads: list[SecretRead], *, since: datetime) -> list[Signal]:
    """One credential reads the values of many secrets within an hour, several it never read
    before: what a stolen key does first (the infostealer and agent-config thefts in
    docs/landscape-v7.md). A service that reads the same secrets every day stays quiet."""
    history: dict[str, set[str]] = defaultdict(set)
    window: dict[str, list[SecretRead]] = defaultdict(list)
    for r in reads:
        if r.time < since:
            history[r.credential].update(r.secrets)
        else:
            window[r.credential].append(r)
    out = []
    for cred, rs in sorted(window.items()):
        known = history[cred]
        start = 0
        fired = None
        for end, r in enumerate(rs):
            while r.time - rs[start].time > HARVEST_SPAN:
                start += 1
            seen = {s for x in rs[start : end + 1] for s in x.secrets}
            if len(seen) >= HARVEST_MIN and len(seen - known) >= HARVEST_NEW:
                fired = (start, end)
                break
        if fired is None:
            continue
        first = rs[fired[0]]
        hour = [x for x in rs if first.time <= x.time <= first.time + HARVEST_SPAN]
        names = {s for x in hour for s in x.secrets}
        new = names - known
        ips = sorted({x.ip for x in hour if x.ip})
        out.append(
            Signal(
                detector=SECRET_HARVEST,
                title="Secret harvest",
                credential=cred,
                principal=next((x.principal for x in hour if x.principal), None),
                source="cloudtrail",
                time=rs[fired[1]].time,
                severity=Severity.CRITICAL if len(names) >= HARVEST_CRITICAL else Severity.HIGH,
                reason=(
                    f"{len(names)} secrets read within an hour from {when(first.time)}, "
                    f"{len(new)} of them never read by this credential before. Each value is "
                    "exposed too: contain the credential, then run reflex outbreak scope."
                ),
                evidence=[x.raw_ref for x in hour if x.raw_ref][:50],
                first_event=first.time,
                networks=ips,
            )
        )
    return out


# v8.0: people's sign-ins (BUILD_PLAN 28.2 goal 2). Kept apart from credential events, so no
# earlier detector sees them.
SESSION_HOP = timedelta(hours=1)
PERSON_FOLLOW = timedelta(hours=24)
PERSON_MIN_HISTORY = 3  # earlier sign-ins before a person's new network counts as new
PERSON_SOURCE = "entra:person"
PERSON_GITHUB = "github:person"


def _who(user_id: str | None, upn: str | None) -> str:
    return (upn or user_id or "unknown").lower()


def _first_device_code(
    people: people_logs.Records, since: datetime
) -> list[tuple[people_logs.SignIn, people_logs.SignIn | None]]:
    """Each person's device code sign-ins from ``since``, when they had none before it, with
    the first use of the same session from another network within an hour (or None)."""
    before = {
        _who(s.user_id, s.upn) for s in people.signins if s.device_code and s.ok and s.at < since
    }
    out = []
    seen: set[tuple[str, str | None]] = set()
    for s in sorted(people.signins, key=lambda x: x.at):
        who = _who(s.user_id, s.upn)
        if s.at < since or not (s.interactive and s.device_code and s.ok) or who in before:
            continue
        if (who, s.session) in seen:
            continue
        seen.add((who, s.session))
        here = people_logs.network(s.ip)
        hop = next(
            (
                x
                for x in sorted(people.signins, key=lambda x: x.at)
                if x.session
                and x.session == s.session
                and s.at <= x.at <= s.at + SESSION_HOP
                and people_logs.network(x.ip) not in (None, here)
            ),
            None,
        )
        out.append((s, hop))
    return out


def phished_signin(people: people_logs.Records, *, since: datetime) -> list[Signal]:
    """A person's device code sign-in, when they never used device code before. The attacker
    starts the flow and the person types its code on the real sign-in page: the campaigns in
    docs/landscape-v8.md. High when the app is the Microsoft Authentication Broker (it can
    register a device) or the session is used from another network within the hour."""
    out = []
    for s, hop in _first_device_code(people, since):
        broker = s.app == people_logs.BROKER_APP
        high = broker or hop is not None
        why = []
        if broker:
            why.append("to the Microsoft Authentication Broker, which can register a device")
        if hop is not None:
            why.append(f"its session was used from {hop.ip} at {when(hop.at)}")
        out.append(
            Signal(
                detector=PHISHED_SIGNIN,
                title="Phished sign-in",
                credential=f"person:{_who(s.user_id, s.upn)}",
                principal=s.upn or s.user_id,
                source=PERSON_SOURCE,
                time=hop.at if hop is not None and not broker else s.at,
                severity=Severity.HIGH if high else Severity.MEDIUM,
                reason=(
                    f"A device code sign-in to {s.app_name} at {when(s.at)}, and this person "
                    "never signed in that way before"
                    + (f": {'; '.join(why)}" if why else "")
                    + ". Ask them whether they typed a code someone sent them; if not, run "
                    "reflex sessions scope. A password reset alone doesn't end it."
                ),
                evidence=[f"session {s.session}" if s.session else f"sign-in {when(s.at)}"],
                first_event=s.at,
                networks=sorted({x for x in (s.ip, hop.ip if hop else None) if x}),
            )
        )
    return out


def _risky(people: people_logs.Records, since: datetime) -> dict[str, list[datetime]]:
    """When each person had a risky sign-in: a first device code sign-in, or an interactive
    sign-in from a network they never used after at least ``PERSON_MIN_HISTORY`` sign-ins."""
    out: dict[str, list[datetime]] = defaultdict(list)
    for s, _ in _first_device_code(people, since):
        out[_who(s.user_id, s.upn)].append(s.at)
    history: dict[str, list[people_logs.SignIn]] = defaultdict(list)
    for s in sorted(people.signins, key=lambda x: x.at):
        who = _who(s.user_id, s.upn)
        past = history[who]
        if s.at >= since and s.interactive and s.ok and len(past) >= PERSON_MIN_HISTORY:
            known = {people_logs.network(x.ip) for x in past}
            if people_logs.network(s.ip) not in known:
                out[who].append(s.at)
        if s.ok:
            past.append(s)
    return out


def person_foothold(
    people: people_logs.Records,
    *,
    since: datetime,
    links: dict[str, str] | None = None,
) -> list[Signal]:
    """Within a day of a person's risky sign-in, the same person registers a device or security
    info (high), or a new GitHub OAuth token of theirs with workflow scope is used (medium).
    A device's token survives a password reset. Without a risky sign-in, nothing: people get
    new phones. ``links`` maps a GitHub login to the person's sign-in name (from users.json)."""
    risky = _risky(people, since)

    def after(who: str, t: datetime) -> datetime | None:
        return next((r for r in sorted(risky.get(who, [])) if r <= t <= r + PERSON_FOLLOW), None)

    out = []
    devices: set[str] = set()
    for d in sorted(people.devices, key=lambda x: x.at):
        who = _who(d.user_id, d.upn)
        if d.at < since or not d.ok or d.op == "delete" or d.device in devices:
            continue
        if (r := after(who, d.at)) is None:
            continue
        devices.add(d.device)  # registering it and adding its owner are one foothold
        out.append(
            Signal(
                detector=PERSON_FOOTHOLD,
                title="Device registered after a risky sign-in",
                credential=f"person:{who}",
                principal=d.upn or d.user_id,
                source=PERSON_SOURCE,
                time=d.at,
                severity=Severity.HIGH,
                reason=(
                    f"Device {d.name} was registered for this person at {when(d.at)}, "
                    f"{int((d.at - r).total_seconds() // 60)} min after a risky sign-in. Its "
                    "token survives a password reset: delete the device first, then revoke "
                    "sessions (reflex sessions plan)."
                ),
                evidence=[f"device {d.device}"],
                first_event=r,
                networks=[d.ip] if d.ip else [],
            )
        )
    for m in sorted(people.methods, key=lambda x: x.at):
        who = _who(m.user_id, m.upn)
        if m.at < since or not m.ok or m.op != "register" or (r := after(who, m.at)) is None:
            continue
        out.append(
            Signal(
                detector=PERSON_FOOTHOLD,
                title="Security info registered after a risky sign-in",
                credential=f"person:{who}",
                principal=m.upn or m.user_id,
                source=PERSON_SOURCE,
                time=m.at,
                severity=Severity.HIGH,
                reason=(
                    f"{m.method} was registered for this person at {when(m.at)}, "
                    f"{int((m.at - r).total_seconds() // 60)} min after a risky sign-in. Ask "
                    "them; if it isn't theirs, remove it before resetting the password."
                ),
                evidence=[f"security info {when(m.at)}"],
                first_event=r,
                networks=[m.ip] if m.ip else [],
            )
        )
    first_use: dict[str, datetime] = {}
    for x in people.tokens:
        first_use[x.token] = min(first_use.get(x.token, x.at), x.at)
    done: set[str] = set()
    for x in sorted(people.tokens, key=lambda x: x.at):
        person = (links or {}).get(x.login.lower())
        if person is None or x.token in done or "workflow" not in x.scopes:
            continue
        if first_use[x.token] < since or (r := after(person, x.at)) is None:
            continue
        done.add(x.token)
        out.append(
            Signal(
                detector=PERSON_FOOTHOLD,
                title="New GitHub token after a risky sign-in",
                credential=f"person:{person}",
                principal=x.login,
                source=PERSON_GITHUB,
                time=x.at,
                severity=Severity.MEDIUM,
                reason=(
                    f"A GitHub OAuth token of {x.login} with workflow scope was first used at "
                    f"{when(x.at)}, after a risky sign-in. Ask them; if it isn't theirs, revoke "
                    "the app's authorisation and review what it pushed."
                ),
                evidence=[f"hashed token {x.token}"],
                first_event=r,
                networks=[x.ip] if x.ip else [],
            )
        )
    return out


# -- v9.0: trusts that mint without a key --------------------------------------------------


def _minted(exchanges: list[Exchange], since: datetime) -> list[Exchange]:
    """Successful GitHub web identity exchanges into AWS roles, from ``since``."""
    return [
        x
        for x in exchanges
        if x.provider == "aws" and x.github and not x.refused and x.at >= since and x.subject
    ]


def _trust_signal(x: Exchange, detector: str, title: str, sev: Severity, reason: str) -> Signal:
    return Signal(
        detector=detector,
        title=title,
        credential=x.session_key or x.target,
        principal=x.session_arn or x.target,
        source="cloudtrail",
        time=x.at,
        severity=sev,
        reason=reason,
        evidence=[x.ref] if x.ref else [],
        first_event=x.at,
        networks=[x.ip] if x.ip else [],
    )


def subject_grade(
    history: list[str], subject: str, owners: frozenset[str]
) -> tuple[Severity, str] | None:
    """How new a subject is to a role that minted for ``history`` before: the severity and
    why, or None when it raises nothing. The trust race grades with this too."""
    if subject in history:
        return None
    known = [p for k in history if (p := gh.parts(k))]
    p = gh.parts(subject)
    if known:
        if p is None:
            return Severity.MEDIUM, "a subject Reflex can't parse (customised?)"
        if gh.is_pull_request(subject):
            return Severity.HIGH, "a pull request run, which anyone who opens one can start"
        if p.owner_name.lower() not in {k.owner_name.lower() for k in known}:
            return Severity.HIGH, f"an owner the role never saw ({p.owner_name})"
        if p.full_name.lower() not in {k.full_name.lower() for k in known}:
            return Severity.HIGH, f"a repository the role never saw ({p.full_name})"
        return Severity.MEDIUM, "a new branch, tag or environment of a known repository"
    if owners and (p is None or p.owner_name.lower() not in owners):
        return Severity.HIGH, "an owner oidc.yaml doesn't list"
    return None


def new_subject(
    exchanges: list[Exchange],
    baseline: Baseline,
    *,
    since: datetime,
    oidc: OidcConfig | None = None,
) -> list[Signal]:
    """A GitHub subject minting credentials into a role that has never seen it (v9.0). High
    for an owner or a repository the role never saw, or a pull request run; medium for a new
    branch, tag or environment of a repository it knows. A role with no history raises only
    for an owner ``oidc.yaml`` doesn't list: a new deploy is normal."""
    out = []
    seen: set[tuple[str, str]] = set()
    owners = oidc.owners if oidc is not None else frozenset()
    for x in _minted(exchanges, since):
        subject = str(x.subject)
        if (x.target, subject) in seen:
            continue
        seen.add((x.target, subject))
        graded = subject_grade(baseline.subjects.get(x.target, []), subject, owners)
        if graded is None:
            continue
        sev, why = graded
        role = x.target.rsplit("/", 1)[-1]
        out.append(
            _trust_signal(
                x,
                NEW_SUBJECT,
                "New subject minted credentials",
                sev,
                f"{defanged(subject)} minted credentials into role {defanged(role)} at "
                f"{when(x.at)}: {why}. If it isn't a deploy you expect, run reflex trust map "
                "on the role, then reflex trust close: narrow the trust before revoking.",
            )
        )
    return out


def off_runners(exchanges: list[Exchange], oidc: OidcConfig, *, since: datetime) -> list[Signal]:
    """A GitHub token exchanged from an address outside GitHub's Actions ranges and your
    self-hosted runners (v9.0): an OIDC token taken off its runner, as the worms in
    docs/landscape-v9.md did. High."""
    out = []
    seen: set[tuple[str, str]] = set()
    for x in _minted(exchanges, since):
        if not x.ip or oidc.on_runner(x.ip) is not False or (x.target, x.ip) in seen:
            continue
        seen.add((x.target, x.ip))
        role = x.target.rsplit("/", 1)[-1]
        out.append(
            _trust_signal(
                x,
                OFF_RUNNERS,
                "Token exchanged off the runners",
                Severity.HIGH,
                f"{defanged(x.subject)} minted credentials into role {defanged(role)} from "
                f"{x.ip} at {when(x.at)}, outside GitHub's Actions ranges and your runner "
                "networks: a token used away from its runner. Revoke the role's sessions, then "
                "reflex trust close.",
            )
        )
    return out

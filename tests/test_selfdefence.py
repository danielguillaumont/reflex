"""v3.0 C1: Reflex can't be hidden behind, framed, starved or quietly rewritten (BUILD_PLAN 23).

Every fixture here is fake: documentation addresses, account 111111111111, keys that can't work.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from reflex_responder.cli import EXIT_ERROR, app
from reflex_responder.ledger import Ledger, _line_hash, canonical, verify
from reflex_responder.models import Event, Severity
from reflex_responder.react.queue import _order
from reflex_responder.react.state import PendingAction, Target
from reflex_responder.sense import detectors as d
from reflex_responder.sense.alerts import group
from reflex_responder.sense.baseline import Baseline, build
from reflex_responder.sense.logs import Exposure, from_records, quarantined
from reflex_responder.shadow.engine import Ledger as ShadowLedger
from reflex_responder.shadow.engine import decide
from reflex_responder.shadow.policy import Caps, load
from reflex_responder.text import md_text
from reflex_responder.timeline import Responders, is_responder, posing
from tests import aws_fixture as fx
from tests.test_shadow import _alert, _policy

ROOT = Path(__file__).resolve().parents[1]
SENSE = ROOT / "fixtures" / "sense"
BURST = SENSE / "burst-aws.cloudtrail.json"
EXAMPLE = ROOT / "src" / "reflex_responder" / "react" / "example.yaml"
T0 = datetime(2026, 12, 11, 10, 0, tzinfo=UTC)
OWN_ROLE = "arn:aws:sts::111111111111:assumed-role/ReflexReadOnly/RFX-20261211-0b0b"
HOSTILE = "aws-cli/2 [verify rotation](https://198.51.100.9/x) <img src=x> | `curl x | sh`"


def _ev(principal: str | None, agent: str = "reflex/3.0.0 case/x", n: int = 0) -> Event:
    return Event(
        time=T0 + timedelta(seconds=n),
        source="cloudtrail",
        action="iam:ListUsers",
        ip="203.0.113.66",
        user_agent=agent,
        credential_id=fx.KEY,
        principal=principal,
        raw_ref=f"cloudtrail:us-east-1:{n}",
    )


def _camouflaged(tmp_path: Path) -> Path:
    """The Burst fixture with Reflex's user agent added to every attacker call."""
    data = json.loads(BURST.read_text(encoding="utf-8"))
    for r in data["Records"]:
        if str(r.get("sourceIPAddress", "")).startswith("203.0.113."):
            r["userAgent"] = f"{r.get('userAgent') or ''} reflex/2.0.0"
    path = tmp_path / "camo.cloudtrail.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


# -- Camouflage -------------------------------------------------------------------------------


def test_reflex_s_own_calls_need_its_identity_and_its_agent() -> None:
    own = Responders.of(["reflex-bot"])
    assert is_responder(_ev(OWN_ROLE))
    assert is_responder(_ev("arn:aws:iam::111111111111:role/ReflexContain"))
    assert is_responder(_ev("reflex-bot"), own)
    assert not is_responder(_ev(fx.USER_ARN))  # the agent alone is no longer enough
    assert not is_responder(_ev(OWN_ROLE, agent="aws-cli/2"))
    assert not is_responder(_ev("arn:aws:iam::111111111111:role/ReflexReadOnlyX"))
    assert is_responder(_ev(fx.USER_ARN), trust_mark=True)  # earlier releases, for replays
    assert posing(_ev(fx.USER_ARN))
    assert not posing(_ev(OWN_ROLE))


def test_the_camouflaged_burst_is_caught(tmp_path: Path) -> None:
    out = tmp_path / "out"
    result = CliRunner().invoke(app, ["sense", str(_camouflaged(tmp_path)), "--out", str(out)])
    signals = [json.loads(x) for x in (out / "signals.jsonl").read_text("utf-8").splitlines()]
    found = {(s["detector"], s["credential"]) for s in signals}
    assert (d.BURST, fx.KEY) in found  # the attack is examined again
    assert (d.POSING, fx.KEY) in found
    posing_signal = next(
        s for s in signals if s["detector"] == d.POSING and s["credential"] == fx.KEY
    )
    assert posing_signal["severity"] == "critical"
    assert "Set aside" not in result.output


def test_one_call_is_high_and_more_are_critical() -> None:
    [one] = d.posing_as_reflex([_ev(fx.USER_ARN)])
    assert one.severity is Severity.HIGH
    assert "heal verify --probe" in one.reason
    [many] = d.posing_as_reflex([_ev(fx.USER_ARN, n=n) for n in range(3)])
    assert many.severity is Severity.CRITICAL
    assert d.posing_as_reflex([_ev(OWN_ROLE, n=n) for n in range(3)]) == []


def test_responder_names_reflex_s_own_identities(tmp_path: Path) -> None:
    github = SENSE / "burst-github.audit-log.json"
    plain = CliRunner().invoke(app, ["sense", str(github), "--out", str(tmp_path / "a")])
    assert "RFX-S-009" in plain.output
    named = CliRunner().invoke(
        app, ["sense", str(github), "--out", str(tmp_path / "b"), "--responder", "dana-dev"]
    )
    assert "Set aside 1 of Reflex's own calls." in named.output
    assert "RFX-S-009" not in named.output


def test_the_example_policy_contains_a_critical_poser() -> None:
    rules = load(EXAMPLE, today=T0.date())
    alert = _alert(1, T0, detector=d.POSING)
    decisions = decide([alert], rules, Baseline(), ledger=ShadowLedger())
    assert ("aws-posing-as-reflex", "would_act") in {(x.policy, x.outcome) for x in decisions}


# -- Framing ----------------------------------------------------------------------------------


def _attach(who: dict[str, Any]) -> dict[str, Any]:
    return {
        "eventTime": "2026-12-11T10:00:10Z",
        "eventSource": "iam.amazonaws.com",
        "eventName": "AttachUserPolicy",
        "awsRegion": "us-east-1",
        "eventID": "00000000-0000-4000-8000-00000000f4a1",
        "recipientAccountId": fx.ACCOUNT,
        "userIdentity": who,
        "requestParameters": {
            "userName": fx.USER,
            "policyArn": "arn:aws:iam::aws:policy/AWSCompromisedKeyQuarantineV4",
        },
        "responseElements": None,
    }


AWS = {"type": "AWSService", "invokedBy": "iam.amazonaws.com"}
INSIDER = {
    "type": "IAMUser",
    "arn": "arn:aws:iam::111111111111:user/intern",
    "accountId": fx.ACCOUNT,
}


def test_only_aws_s_own_quarantine_is_a_confirmed_report() -> None:
    confirmed = quarantined(_attach(AWS))
    framed = quarantined(_attach(INSIDER))
    assert confirmed is not None
    assert confirmed.confirmed
    assert "V4" in confirmed.by  # later versions of the policy match too
    assert framed is not None
    assert not framed.confirmed
    assert "user/intern" in framed.by
    assert "not by AWS" in framed.by


def test_a_framed_user_is_high_and_waits() -> None:
    events = from_records("burst", json.loads(BURST.read_text("utf-8"))["Records"]).events
    framed = quarantined(_attach(INSIDER))
    assert framed is not None
    signals = d.reported_exposed(events, build([], until=T0), [framed])
    assert signals
    assert all(s.severity is Severity.HIGH for s in signals)
    assert all("anyone allowed to attach the policy" in s.reason for s in signals)
    rules = load(EXAMPLE, today=T0.date())
    [alert] = group([signals[0]])
    decisions = decide([alert], rules, Baseline(), ledger=ShadowLedger())
    assert "aws-key-reported-exposed" not in {x.policy for x in decisions}


def test_the_provider_s_report_leads_when_both_arrive() -> None:
    framed = Exposure(fx.KEY, None, T0, "arn:aws:iam::111111111111:user/intern", confirmed=False)
    real = Exposure(fx.KEY, None, T0 + timedelta(minutes=1), "AWS Health")
    [s] = d.reported_exposed([], build([], until=T0), [framed, real])
    assert s.severity is Severity.CRITICAL
    assert s.reason.startswith("AWS Health")


# -- Starving the caps ------------------------------------------------------------------------


def test_the_reserve_keeps_room_for_a_critical_alert(tmp_path: Path) -> None:
    text = _policy(tmp_path).read_text("utf-8")
    assert "reserve_critical: 3" in text
    rules = load(_policy(tmp_path), today=T0.date())
    decoys = [
        _alert(n, T0 + timedelta(minutes=n)).model_copy(update={"severity": Severity.HIGH})
        for n in range(1, 5)
    ]
    real = _alert(9, T0 + timedelta(minutes=5))
    ledger = ShadowLedger()
    decisions = decide([*decoys, real], rules, Baseline(), ledger=ledger)
    acted = {x.credential for x in decisions if x.outcome == "would_act"}
    capped = {x.credential for x in decisions if x.outcome == "capped"}
    assert real.credential in acted
    assert decoys[3].credential in capped  # three decoys act, the fourth would take the reserve


def test_caps_refuse_a_reserve_as_big_as_the_cap() -> None:
    try:
        Caps(per_hour=1, per_day=1, reserve_critical=1)
    except ValueError:
        return
    raise AssertionError("a reserve equal to the hourly cap was accepted")


def _pending(ident: str, severity: str, due: datetime) -> PendingAction:
    return PendingAction(
        id=ident,
        decision="RFX-D-0000000000",
        alert="RFX-A-0000000000",
        severity=severity,
        policy="p",
        action="aws.deactivate_access_key",
        tier=1,
        credential=fx.KEY,
        target=Target(provider="aws", where=fx.ACCOUNT),
        fires_at=due,
        first_event=due,
        queued_at=due,
        due_at=due,
    )


def test_due_actions_go_by_severity_first(tmp_path: Path) -> None:
    rules = load(EXAMPLE, today=T0.date())
    early = _pending("RFX-X-0000000001", "medium", T0)
    late = _pending("RFX-X-0000000002", "critical", T0 + timedelta(minutes=10))
    assert sorted([early, late], key=lambda a: _order(a, rules))[0] is late
    v2 = load(ROOT / "src" / "reflex_responder" / "race" / "policy-v2.yaml", today=T0.date())
    assert sorted([early, late], key=lambda a: _order(a, v2))[0] is early


# -- Rewriting the ledger ---------------------------------------------------------------------


def _rewrite(path: Path) -> None:
    """What someone with write access to the folder can do: rebuild the chain from scratch."""
    lines = [json.loads(x) for x in path.read_text("utf-8").splitlines()]
    prev = "0" * 64
    out = []
    for entry in lines:
        entry["status"] = "refused" if entry["status"] == "ok" else entry["status"]
        entry["prev_hash"] = prev
        entry["hash"] = _line_hash(entry)
        prev = entry["hash"]
        out.append(canonical(entry))
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


def test_a_sealed_head_catches_a_rewritten_ledger(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    ledger = Ledger(path)
    for n in range(3):
        ledger.append("op", service="test", params={"n": n}, now=T0 + timedelta(seconds=n))
    head = verify(path).head
    if verify(path).head != head or not verify(path, head).ok:
        raise AssertionError("an untouched ledger must pass with its own head")
    _rewrite(path)
    assert verify(path).ok  # the chain alone can't tell
    sealed = verify(path, head)
    assert not sealed.ok
    assert sealed.reason == "the expected hash is no longer in the chain"
    result = CliRunner().invoke(app, ["verify", str(tmp_path), "--expect", head])
    assert result.exit_code == EXIT_ERROR
    assert "no longer in the chain" in result.output


# -- Text the attacker chose ------------------------------------------------------------------


def test_hostile_text_renders_inert() -> None:
    text = md_text(HOSTILE + "‮\n# heading")
    assert "](" not in text.replace("\\](", "")
    assert re.search(r"(?<!\\)<img", text) is None
    assert "\\<img" in text
    assert "https://" not in text
    assert "\n" not in text
    assert "‮" not in text
    assert "\\|" in text
    assert "\\`" in text
    assert md_text("13 call(s) access_key") == "13 call(s) access_key"  # Reflex's own text reads


def test_alerts_page_quotes_a_hostile_user_agent_inertly(tmp_path: Path) -> None:
    data = json.loads(BURST.read_text(encoding="utf-8"))
    for r in data["Records"]:
        if str(r.get("sourceIPAddress", "")).startswith("203.0.113."):
            r["userAgent"] = HOSTILE
    path = tmp_path / "hostile.cloudtrail.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    out = tmp_path / "out"
    CliRunner().invoke(app, ["sense", str(path), "--out", str(out)])
    page = (out / "alerts.md").read_text(encoding="utf-8")
    assert "verify rotation" in page  # still shown, so a person sees what it was
    assert "](https://" not in page
    assert re.search(r"(?<!\\)<img", page) is None
    assert re.search(r"(?<!\\)`curl x", page) is None

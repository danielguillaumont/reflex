from datetime import timedelta

from reflex_responder.models import Event, Phase
from reflex_responder.providers.base import Ctx
from reflex_responder.timeline import process
from tests.builders import ATTACKER, HOME, LEAK, T0


def _ev(sec: float, ip: str, ua: str = "aws-cli/2.30") -> Event:
    return Event(
        time=T0 + timedelta(seconds=sec),
        source="cloudtrail",
        action="s3:List",
        ip=ip,
        user_agent=ua,
    )


def _ctx(leak: bool = True) -> Ctx:
    return Ctx(
        case_id="RFX-20261211-0a0a",
        now=LEAK + timedelta(hours=1),
        window_start=T0 - timedelta(days=1),
        window_end=LEAK + timedelta(hours=1),
        leaked_at=LEAK if leak else None,
    )


def test_leak_split_and_novelty() -> None:
    events = [_ev(0, HOME), _ev(500, HOME), _ev(600, ATTACKER, "python-requests/2.32")]
    out = process(events, _ctx())
    assert [e.phase for e in out] == [Phase.BEFORE_LEAK, Phase.AFTER_LEAK, Phase.AFTER_LEAK]
    assert [e.novel_network for e in out] == [False, False, True]
    assert out[2].novel_agent


def test_responder_events_are_separated_and_never_novel() -> None:
    out = process([_ev(600, "192.0.2.5", "Boto3/1.40 reflex/0.1 case/RFX-1")], _ctx())
    assert out[0].responder
    assert not out[0].novel_network


def test_bursts_need_five_fast_calls_from_one_network() -> None:
    fast = [_ev(600 + i, ATTACKER) for i in range(6)]
    slow = [_ev(1000 + 60 * i, ATTACKER) for i in range(6)]
    other = [_ev(605.5, HOME)]
    out = process([*fast, *slow, *other], _ctx())
    ids = {e.burst_id for e in out if e.ip == ATTACKER and e.time < T0 + timedelta(seconds=700)}
    assert ids == {1}
    assert all(e.burst_id is None for e in out if e.time >= T0 + timedelta(seconds=1000))


def test_no_leak_time_means_unsplit() -> None:
    out = process([_ev(0, HOME)], _ctx(leak=False))
    assert out[0].phase is Phase.UNSPLIT
    assert not out[0].novel_network

"""``race.html`` (BUILD_PLAN 21.1, goal 5): one race, replayed on one clock.

Three lanes: the attacker's calls, their log records arriving, and what Reflex did. The gap
between a call and its record arriving is drawn, not hidden. The page is one file. Its policy
allows its own inline style and script and nothing else, so it loads nothing from anywhere."""

from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime
from importlib import resources
from typing import Any

REPLAY_FILE = "race.html"


def _clock(seconds: int | None) -> str:
    if seconds is None:
        return "never"
    if seconds >= 3600:
        return f"{seconds // 3600}h{(seconds % 3600) // 60:02d}m"
    return f"{seconds // 60}m{seconds % 60:02d}s"


def _at(result: dict[str, Any], when: str | None) -> int | None:
    if when is None:
        return None
    return int(
        (datetime.fromisoformat(when) - datetime.fromisoformat(result["t0"])).total_seconds()
    )


def credentials(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Each credential the attacker held: where it came from, when it last worked, and whether it
    still works at the end."""
    steps = result["attacker"]["steps"]
    survived = set(result["outcome"]["survived"])
    out = []
    for cred in result["attacker"]["credentials"]:
        made = next((s for s in steps if s["made"] == cred), None)
        worked = [s for s in steps if s["credential"] == cred and s["ok"]]
        refused = [s for s in steps if s["credential"] == cred and not s["ok"]]
        out.append(
            {
                "credential": cred,
                "origin": "leaked"
                if cred == result["leaked"]
                else f"made by {made['op']}"
                if made
                else "made",
                "from": _at(result, made["t"]) if made else 0,
                "last_worked": _at(result, worked[-1]["t"]) if worked else None,
                "first_refused": _at(result, refused[0]["t"]) if refused else None,
                "still_works": cred in survived,
            }
        )
    return out


def _fate(c: dict[str, Any]) -> str:
    if c["still_works"]:
        return "still works at the end"
    if c["first_refused"] is not None:
        return f"first refused at {_clock(c['first_refused'])}"
    return "not working at the end"


def got_first(result: dict[str, Any]) -> list[tuple[str, str, int]]:
    """What the attacker got before Reflex's first containment took effect: (stage, call, count)
    for every call that worked. With no containment, everything it got."""
    cutoff = result["outcome"]["seconds_to_contain"]
    counts: Counter[tuple[str, str]] = Counter(
        (s["stage"], s["op"])
        for s in result["attacker"]["steps"]
        if s["ok"] and (cutoff is None or (_at(result, s["t"]) or 0) < cutoff)
    )
    return [(stage, op, n) for (stage, op), n in counts.items()]


def render(result: dict[str, Any]) -> str:
    s = result["settings"]
    o = result["outcome"]
    esc = html.escape
    title = f"Race: {s['attacker']} ({s['speed']}) against {s['contender']}"
    data = json.dumps(result, sort_keys=True).replace("<", "\\u003c")
    tiles = [
        ("Objective reached", _clock(o["seconds_to_objective"])),
        ("First alert", _clock(o["seconds_to_alert"])),
        ("Contained", _clock(o["seconds_to_contain"])),
        ("Dark", _clock(o["seconds_to_dark"])),
        ("Objective calls that worked", str(o["objective_calls"])),
        ("Attacker had access for", _clock(o["seconds_exposed"])),
    ]
    tile_html = "".join(
        f'<div class="tile"><div class="k">{esc(k)}</div><div class="v">{esc(v)}</div></div>'
        for k, v in tiles
    )
    if o["winner"] == "reflex":
        verdict = "Reflex wins: the attacker never reached its objective, and nothing survived."
    elif not o["survived"]:
        verdict = "Ended: nothing the attacker holds works any more, but it reached its objective."
    else:
        verdict = "The attacker wins: " + "; ".join(o["reasons"]) + "."
    creds = "".join(
        f"<tr><td><code>{esc(c['credential'])}</code></td><td>{esc(c['origin'])}</td>"
        f"<td>{esc(_clock(c['from']))}</td><td>{esc(_clock(c['last_worked']))}</td>"
        f'<td class="{"a" if c["still_works"] else "ok"}">'
        f"{_fate(c)}"
        "</td></tr>"
        for c in credentials(result)
    )
    got = got_first(result)
    got_title = (
        f"What the attacker got before containment took effect ({_clock(o['seconds_to_contain'])})"
        if o["seconds_to_contain"] is not None
        else "What the attacker got (Reflex contained nothing)"
    )
    got_html = (
        "".join(
            f"<tr><td>{esc(stage)}</td><td><code>{esc(op)}</code></td><td>{n}</td></tr>"
            for stage, op, n in got
        )
        or '<tr><td colspan="3">Nothing.</td></tr>'
    )
    delays = "".join(
        f"<li><b>{esc(k.replace('_', ' '))}</b>: {esc(str(v))}</li>" for k, v in s["delays"].items()
    )
    return _PAGE.format(
        title=esc(title),
        verdict=esc(verdict),
        tiles=tile_html,
        creds=creds,
        got_title=esc(got_title),
        got=got_html,
        delays=delays,
        seed=esc(str(s["seed"])),
        poll=esc(s["poll"]),
        data=data,
    )


_PAGE = (resources.files("reflex_responder.race") / "replay.html").read_text(encoding="utf-8")

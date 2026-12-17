"""Hunt a vendor advisory in the logs (BUILD_PLAN 26.2, goal 3).

``reflex vendor hunt`` reads the same logs Sense reads (CloudTrail, Entra sign-ins, the GitHub
audit log, Salesforce event logs) and lists every event that matches the advisory:

- from one of its networks, or with one of its user agents: **Confirmed** attacker use;
- by one of the apps it names, in its window, from anywhere else: the vendor's own traffic or
  the attacker's from an address the advisory doesn't list. **Possible**, listed so a person
  can tell them apart.

Nothing matching is not "no activity": a log not given is a gap, and the run says which sources
it read.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from reflex_responder.models import Event
from reflex_responder.sense.logs import load_all
from reflex_responder.sense.run import dedupe
from reflex_responder.sense.salesforce import APP_PREFIX
from reflex_responder.text import defanged, md_text
from reflex_responder.vendor.scope import Advisory

HUNT_FILE = "hunt.json"
SOURCES = ("cloudtrail", "entra", "github", "salesforce")


@dataclass
class Hit:
    credential: str
    grade: str
    why: set[str] = field(default_factory=set)
    principals: set[str] = field(default_factory=set)
    networks: set[str] = field(default_factory=set)
    events: list[Event] = field(default_factory=list)


def _named(e: Event, adv: Advisory) -> bool:
    cred = e.credential_id or ""
    if cred.startswith(APP_PREFIX):
        return cred[len(APP_PREFIX) :] in adv.apps.salesforce
    if e.source.startswith("entra"):
        return cred in adv.apps.entra or (e.principal or "") in adv.apps.entra
    return False


def _ioc(e: Event, nets: list[Any], agents: list[str]) -> str | None:
    if e.ip:
        try:
            addr = ipaddress.ip_address(e.ip)
        except ValueError:
            addr = None
        for n in nets:
            if addr is not None and addr.version == n.version and addr in n:
                return f"from {n}, a network the advisory lists"
    ua = (e.user_agent or "").lower()
    for a in agents:
        if a and a.lower() in ua:
            return f"user agent {a}, which the advisory lists"
    return None


def hunt(adv: Advisory, paths: list[Path]) -> dict[str, Any]:
    files = load_all(paths)
    events = sorted(dedupe(e for f in files for e in f.events), key=lambda e: e.time)
    nets = []
    for n in adv.iocs.networks:
        try:
            nets.append(ipaddress.ip_network(n, strict=False))
        except ValueError:
            continue
    hits: dict[str, Hit] = {}
    for e in events:
        cred = e.credential_id or "unknown"
        why = _ioc(e, nets, adv.iocs.user_agents)
        if why is not None:
            hit = hits.setdefault(cred, Hit(cred, "confirmed"))
            hit.grade = "confirmed"
        elif _named(e, adv) and adv.window.covers(e.time):
            hit = hits.setdefault(cred, Hit(cred, "possible"))
            why = "an app the advisory names, in its window, from a network it doesn't list"
        else:
            continue
        hit.why.add(why)
        hit.events.append(e)
        if e.principal:
            hit.principals.add(e.principal)
        if e.ip:
            hit.networks.add(e.ip)
    read = sorted({e.source.split(":", 1)[0] for e in events})
    gaps = [
        f"no {s} log was given: matches there are unknown, not absent"
        for s in SOURCES
        if not any(r.startswith(s) for r in read)
    ]
    rows = sorted(hits.values(), key=lambda h: (h.grade != "confirmed", h.events[0].time))
    return {
        "schema": 1,
        "kind": "vendor-hunt",
        "advisory": defanged(adv.name),
        "read": read,
        "files": [p.name for p in paths],
        "events": len(events),
        "gaps": gaps,
        "hits": [_row(h) for h in rows],
    }


def _row(h: Hit) -> dict[str, Any]:
    return {
        "credential": defanged(h.credential),
        "grade": h.grade,
        "why": sorted(defanged(w, 200) for w in h.why),
        "principals": sorted(defanged(p) for p in h.principals)[:20],
        "networks": sorted(defanged(n) for n in h.networks)[:20],
        "events": len(h.events),
        "first": h.events[0].time.isoformat(),
        "last": h.events[-1].time.isoformat(),
        "actions": sorted({defanged(e.action, 80) for e in h.events})[:20],
        "evidence": [defanged(e.raw_ref) for e in h.events if e.raw_ref][:50],
    }


def render_md(data: dict[str, Any]) -> str:
    hits = data["hits"]
    confirmed = [h for h in hits if h["grade"] == "confirmed"]
    lines = [
        f"# Hunt: {md_text(data['advisory'])}",
        "",
        f"{data['events']} event(s) read from {', '.join(data['read']) or 'nothing'}. "
        f"{len(confirmed)} credential(s) with Confirmed attacker use, "
        f"{len(hits) - len(confirmed)} with activity to check.",
        "",
    ]
    if data["gaps"]:
        lines += ["## Gaps", "", *[f"- {md_text(g)}" for g in data["gaps"]], ""]
    lines += [
        "## Matches",
        "",
        "| Credential | Grade | Events | First | Last | Networks | Why |",
        "|---|---|---|---|---|---|---|",
    ]
    for h in hits:
        lines.append(
            f"| {md_text(h['credential'])} | {h['grade'].capitalize()} | {h['events']} "
            f"| {h['first']} | {h['last']} | {md_text(', '.join(h['networks'][:5]))} "
            f"| {md_text('; '.join(h['why']), 300)} |"
        )
    lines.append("")
    return "\n".join(lines)


def write(data: dict[str, Any], out: Path) -> tuple[Path, Path]:
    out.mkdir(parents=True, exist_ok=True)
    js, md = out / HUNT_FILE, out / "hunt.md"
    js.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    md.write_text(render_md(data), encoding="utf-8", newline="\n")
    return js, md

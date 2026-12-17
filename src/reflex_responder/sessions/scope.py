"""What a phished person's attacker holds (BUILD_PLAN 28.2 goal 1).

A phished sign-in is a person's device code sign-in, any record of theirs from a network the
incident names, or a person the incident names. After it, in the incident window (or, with no
incident, the next 24 hours), the attacker may hold:

- ``device``: an Entra device registered, or an owner added to one. Its Primary Refresh Token
  survives a password reset, so it has to go first.
- ``method``: security info registered (an MFA method of the attacker's).
- ``session``: an Entra sign-in session: the device code sign-in's own, and any used from an
  incident network.
- ``oauth-token``: a GitHub OAuth token of the person's first used in that time.
- ``portal-session`` and ``role-session``: IAM Identity Center tokens and role credentials.

Confirmed when the record comes from a network the incident names, or a device's name matches
the incident's pattern. Possible when it only follows a phished sign-in in time. With no
incident, nothing is Confirmed.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from reflex_responder import __version__
from reflex_responder.outbreak.scope import Window
from reflex_responder.sanitize import UnsafeFixture, check_no_secrets
from reflex_responder.sessions import signins as si
from reflex_responder.text import defanged, md_text

SCHEMA = 1
CONFIRMED = "confirmed"
POSSIBLE = "possible"
FOLLOW = timedelta(hours=24)
# Eviction order inside one provider (BUILD_PLAN 28.2 goal 3).
KINDS = ("device", "method", "session", "oauth-token", "portal-session", "role-session")
PROVIDER = {
    "device": "entra",
    "method": "entra",
    "session": "entra",
    "oauth-token": "github",
    "portal-session": "aws",
    "role-session": "aws",
}
SOURCE_GAPS = {
    "entra-signins": "no Entra sign-ins: device code sign-ins and sessions are not listed",
    "entra-audit": "no Entra audit records: devices and methods are not listed",
    "github-audit": "no GitHub audit log: OAuth tokens are not listed",
    "identity-center": "no IAM Identity Center CloudTrail: portal and role sessions are not listed",
}


class Incident(BaseModel):
    """What the operator knows: a window, the attacker's networks, a device name pattern and
    the people known to be phished."""

    model_config = ConfigDict(extra="forbid")

    name: str
    window: Window
    networks: list[str] = Field(default_factory=list)
    device_pattern: str | None = None
    people: list[str] = Field(default_factory=list)

    @field_validator("networks")
    @classmethod
    def _cidrs(cls, v: list[str]) -> list[str]:
        for n in v:
            ipaddress.ip_network(n, strict=False)
        return v

    @field_validator("device_pattern")
    @classmethod
    def _pattern(cls, v: str | None) -> str | None:
        if v is not None:
            re.compile(v)
        return v


@dataclass
class Person:
    name: str
    entra: str | None = None
    github: str | None = None
    aws: str | None = None


@dataclass
class People:
    people: list[Person] = field(default_factory=list)
    given: bool = False
    unknown: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        self._by: dict[str, str] = {}
        for p in self.people:
            self._by[f"upn:{p.name.lower()}"] = p.name
            for kind, v in (("entra", p.entra), ("github", p.github), ("aws", p.aws)):
                if v:
                    self._by[f"{kind}:{v.lower()}"] = p.name

    def entra(self, user_id: str | None, upn: str | None) -> str:
        for key in (f"entra:{(user_id or '').lower()}", f"upn:{(upn or '').lower()}"):
            if key in self._by:
                return self._by[key]
        name = upn or f"entra:{user_id or 'unknown'}"
        if self.given:
            self.unknown.add(f"Entra {upn or user_id}")
        return name

    def github(self, login: str) -> str:
        if (hit := self._by.get(f"github:{login.lower()}")) is not None:
            return hit
        if self.given:
            self.unknown.add(f"GitHub {login}")
        return f"github:{login}"

    def aws(self, user_id: str) -> str:
        if (hit := self._by.get(f"aws:{user_id.lower()}")) is not None:
            return hit
        if self.given:
            self.unknown.add(f"Identity Center {user_id}")
        return f"aws:{user_id}"


def read_people(path: Path) -> People:
    """``users.json``: ``{"people": [{"name": UPN, "entra": ID, "github": LOGIN, "aws": ID}]}``."""
    data = json.loads(path.read_text("utf-8"))
    rows = data.get("people") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise ValueError(f"{path.name}: not a users file (see docs/sessions.md).")
    out = []
    for r in rows:
        if isinstance(r, dict) and isinstance(r.get("name"), str):
            out.append(
                Person(
                    name=r["name"].lower(),
                    entra=r.get("entra") if isinstance(r.get("entra"), str) else None,
                    github=r.get("github") if isinstance(r.get("github"), str) else None,
                    aws=r.get("aws") if isinstance(r.get("aws"), str) else None,
                )
            )
    return People(out, given=True)


def read_incident(path: Path) -> Incident:
    text = path.read_text("utf-8")
    try:
        check_no_secrets(text, path.name)
    except UnsafeFixture:
        raise ValueError(f"{path.name} holds a secret value.") from None
    try:
        return Incident.model_validate(yaml.safe_load(text) or {})
    except (yaml.YAMLError, ValidationError, ValueError):
        raise ValueError(f"{path.name}: not an incident file (see docs/sessions.md).") from None


@dataclass
class _Phish:
    at: datetime
    provider: str
    how: str
    ip: str | None
    app: str | None
    confirmed: bool


class _Hold:
    def __init__(self, id_: str, kind: str, what: str) -> None:
        self.id, self.kind, self.what = id_, kind, what
        self.confirmed = False
        self.first: datetime | None = None
        self.last: datetime | None = None
        self.ips: set[str] = set()
        self.why: list[str] = []

    def seen(self, at: datetime, ip: str | None, confirmed: bool, why: str) -> None:
        self.first = at if self.first is None else min(self.first, at)
        self.last = at if self.last is None else max(self.last, at)
        if ip:
            self.ips.add(ip)
        self.confirmed |= confirmed
        if why not in self.why:
            self.why.append(why)

    def row(self) -> dict[str, Any]:
        return {
            "id": defanged(self.id),
            "kind": self.kind,
            "provider": PROVIDER[self.kind],
            "what": defanged(self.what),
            "grade": CONFIRMED if self.confirmed else POSSIBLE,
            "first": self.first.isoformat() if self.first else None,
            "last_used": self.last.isoformat() if self.last else None,
            "networks": sorted({si.network(ip) or ip for ip in self.ips}),
            "why": defanged("; ".join(self.why), 300),
        }


def scope(
    records: si.Records,
    *,
    people: People | None = None,
    incident: Incident | None = None,
) -> dict[str, Any]:
    """``sessions.json``: per person, the phished sign-ins and what the attacker holds."""
    ppl = people or People()
    nets = [ipaddress.ip_network(n, strict=False) for n in (incident.networks if incident else [])]
    pattern = re.compile(incident.device_pattern) if incident and incident.device_pattern else None

    def bad(ip: str | None) -> bool:
        if not ip or not nets:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n for n in nets)

    times = [s.at for s in records.signins] + [d.at for d in records.devices]
    times += [m.at for m in records.methods] + [x.at for x in records.tokens]
    times += [a.at for a in records.sso]
    start = incident.window.start if incident else (min(times) if times else None)
    end = incident.window.end if incident else (max(times) if times else None)

    def inside(t: datetime) -> bool:
        return start is not None and end is not None and start <= t <= end

    # Who each record is about.
    s_who = [ppl.entra(s.user_id, s.upn) for s in records.signins]
    d_who = [ppl.entra(d.user_id, d.upn) for d in records.devices]
    m_who = [ppl.entra(m.user_id, m.upn) for m in records.methods]
    t_who = [ppl.github(t.login) for t in records.tokens]
    a_who = [ppl.aws(a.user_id) for a in records.sso]

    phished: dict[str, list[_Phish]] = {}

    def phish(who: str, p: _Phish) -> None:
        phished.setdefault(who, []).append(p)

    for s, who in zip(records.signins, s_who, strict=True):
        if not inside(s.at) or not s.ok:
            continue
        if s.interactive and s.device_code:
            phish(who, _Phish(s.at, "entra", "device code sign-in", s.ip, s.app_name, bad(s.ip)))
        elif bad(s.ip):
            phish(
                who,
                _Phish(s.at, "entra", "sign-in from an incident network", s.ip, s.app_name, True),
            )
    for d, who in zip(records.devices, d_who, strict=True):
        if inside(d.at) and d.ok and (bad(d.ip) or (pattern and pattern.search(d.name))):
            phish(who, _Phish(d.at, "entra", "rogue device registered", d.ip, None, True))
    for m, who in zip(records.methods, m_who, strict=True):
        if inside(m.at) and m.ok and bad(m.ip):
            phish(who, _Phish(m.at, "entra", "method from an incident network", m.ip, None, True))
    for t, who in zip(records.tokens, t_who, strict=True):
        if inside(t.at) and bad(t.ip):
            phish(
                who,
                _Phish(
                    t.at, "github", "OAuth token used from an incident network", t.ip, t.app, True
                ),
            )
    for a, who in zip(records.sso, a_who, strict=True):
        if inside(a.at) and a.ok and bad(a.ip):
            phish(
                who,
                _Phish(a.at, "aws", "Identity Center from an incident network", a.ip, None, True),
            )
    if incident is not None:
        for name in incident.people:
            phish(
                name.lower(),
                _Phish(
                    incident.window.start, "incident", "named by the incident", None, None, True
                ),
            )

    # Networks each person used before being phished: an AWS session from one is their own.
    def known_nets(who: str, before: datetime) -> set[str]:
        out: set[str] = set()
        groups: list[tuple[list[Any], list[str]]] = [
            (records.signins, s_who),
            (records.sso, a_who),
            (records.tokens, t_who),
        ]
        for rows, whos in groups:
            for r, w in zip(rows, whos, strict=True):
                if w == who and r.at < before and (n := si.network(r.ip)):
                    out.add(n)
        return out

    people_rows = []
    for who in sorted(phished):
        events, kept = [], set()
        for ev in sorted(phished[who], key=lambda p: p.at):
            if (ev.provider, ev.how) not in kept:  # the first of each kind is the story
                kept.add((ev.provider, ev.how))
                events.append(ev)
        first = events[0].at
        until = end if incident and end else first + FOLLOW

        def follows(t: datetime, first: datetime = first, until: datetime = until) -> bool:
            return first - timedelta(minutes=5) <= t <= until

        holds: dict[str, _Hold] = {}

        def hold(id_: str, kind: str, what: str, holds: dict[str, _Hold] = holds) -> _Hold:
            if id_ not in holds:
                holds[id_] = _Hold(id_, kind, what)
            return holds[id_]

        devices: set[str] = set()
        for d, w in zip(records.devices, d_who, strict=True):
            if w != who or not d.ok or d.op == "delete" or not follows(d.at):
                continue
            named = bool(pattern and pattern.search(d.name))
            devices.add(d.device)
            hold(f"entra-device:{d.device}", "device", d.name).seen(
                d.at,
                d.ip,
                bad(d.ip) or named,
                "registered from an incident network"
                if bad(d.ip)
                else "its name matches the incident's pattern"
                if named
                else "registered after a phished sign-in",
            )
        for m, w in zip(records.methods, m_who, strict=True):
            if w != who or not m.ok or m.op != "register" or not follows(m.at):
                continue
            hold(f"entra-method:{who}:{m.at.isoformat()}", "method", m.method).seen(
                m.at,
                m.ip,
                bad(m.ip),
                "registered from an incident network"
                if bad(m.ip)
                else "registered after a phished sign-in",
            )
        phish_sessions = {
            s.session
            for s, w in zip(records.signins, s_who, strict=True)
            if w == who and s.session and s.interactive and s.device_code and follows(s.at)
        }
        for s, w in zip(records.signins, s_who, strict=True):
            if w != who or not s.ok or not follows(s.at):
                continue
            if s.device and s.device in devices:
                hold(f"entra-device:{s.device}", "device", s.device).seen(
                    s.at, s.ip, bad(s.ip), "its token was used to sign in"
                )
            if s.session and (s.session in phish_sessions or bad(s.ip)):
                hold(f"entra-session:{s.session}", "session", s.app_name).seen(
                    s.at,
                    s.ip,
                    bad(s.ip),
                    "used from an incident network" if bad(s.ip) else "a device code sign-in",
                )
        first_use: dict[str, datetime] = {}
        for t, w in zip(records.tokens, t_who, strict=True):
            if w == who:
                first_use[t.token] = min(first_use.get(t.token, t.at), t.at)
        for t, w in zip(records.tokens, t_who, strict=True):
            if w != who or not follows(first_use[t.token]) or not follows(t.at):
                continue
            scopes = ",".join(t.scopes) or "unknown scopes"
            hold(
                f"github-oauth:{t.token}", "oauth-token", f"OAuth app {t.app or '?'} ({scopes})"
            ).seen(
                t.at,
                t.ip,
                bad(t.ip),
                "used from an incident network"
                if bad(t.ip)
                else "first used after a phished sign-in",
            )
        known = known_nets(who, first)
        for a, w in zip(records.sso, a_who, strict=True):
            if w != who or not a.ok or not follows(a.at):
                continue
            new = si.network(a.ip) not in known
            if not (bad(a.ip) or new):
                continue
            why = "from an incident network" if bad(a.ip) else "from a network they never used"
            if a.op == "portal":
                hold(f"aws-portal:{a.user_id}", "portal-session", "access portal session").seen(
                    a.at, a.ip, bad(a.ip), why
                )
            else:
                role = f"{a.account or '?'}/{a.role or '?'}"
                hold(f"aws-role:{role}:{a.user_id}", "role-session", role).seen(
                    a.at, a.ip, bad(a.ip), why
                )
        rows = sorted(
            (h.row() for h in holds.values()),
            key=lambda r: (KINDS.index(r["kind"]), r["first"] or "", r["id"]),
        )
        confirmed = any(p.confirmed for p in events) or any(r["grade"] == CONFIRMED for r in rows)
        people_rows.append(
            {
                "person": defanged(who),
                "grade": CONFIRMED if confirmed else POSSIBLE,
                "phished": [
                    {
                        "at": p.at.isoformat(),
                        "provider": p.provider,
                        "how": p.how,
                        "ip": p.ip,
                        "app": defanged(p.app) if p.app else None,
                        "grade": CONFIRMED if p.confirmed else POSSIBLE,
                    }
                    for p in events
                ],
                "holds": rows,
            }
        )

    gaps = [g for s, g in SOURCE_GAPS.items() if s not in records.sources]
    if not ppl.given:
        gaps.append(
            "no users file: each person is named by each provider's ID, so one person's "
            "footholds in different providers are not joined"
        )
    elif ppl.unknown:
        names = ", ".join(sorted(defanged(u) for u in ppl.unknown)[:10])
        gaps.append(f"{len(ppl.unknown)} identities are not in the users file: {names}")
    if incident is None:
        gaps.append(
            "no incident: nothing is Confirmed, and footholds are those within 24 hours of a "
            "device code sign-in"
        )
    people_rows.sort(key=lambda p: (p["grade"] != CONFIRMED, p["person"]))
    return {
        "schema": SCHEMA,
        "kind": "sessions-scope",
        "reflex_version": __version__,
        "incident": {
            "name": defanged(incident.name if incident else "phished sign-ins"),
            "from": start.isoformat() if start else None,
            "to": end.isoformat() if end else None,
            "networks": list(incident.networks) if incident else [],
            "device_pattern": defanged(incident.device_pattern)
            if incident and incident.device_pattern
            else None,
        },
        "inputs": {
            "signins": len(records.signins),
            "devices": len(records.devices),
            "methods": len(records.methods),
            "tokens": len(records.tokens),
            "identity_center": len(records.sso),
            "sources": sorted(records.sources),
        },
        "read_until": {
            s: (last.isoformat() if (last := records.last(s)) else None)
            for s in sorted(SOURCE_GAPS)
        },
        "gaps": gaps,
        "people": people_rows,
    }


def render_md(data: dict[str, Any]) -> str:
    inc = data["incident"]
    ppl = data["people"]
    holds = [h for p in ppl for h in p["holds"]]
    confirmed = sum(h["grade"] == CONFIRMED for h in holds)
    lines = [
        f"# Phished sign-ins: {md_text(inc['name'])}",
        "",
        f"{inc['from'] or 'any time'} to {inc['to'] or 'now'}. {len(ppl)} person(s) phished. "
        f"{len(holds)} foothold(s): {confirmed} Confirmed, {len(holds) - confirmed} Possible.",
        "",
        "A password reset ends none of these on its own. Next: `reflex sessions plan --dir <this "
        "folder>`.",
        "",
    ]
    if data["gaps"]:
        lines += ["## Gaps", "", *[f"- {md_text(g, 300)}" for g in data["gaps"]], ""]
    for p in ppl:
        lines += [f"## {md_text(p['person'])} ({p['grade'].capitalize()})", ""]
        for ph in p["phished"]:
            lines.append(
                f"- Phished {ph['at']}: {md_text(ph['how'])} ({ph['provider']}"
                + (f", from {md_text(ph['ip'])}" if ph["ip"] else "")
                + ")"
            )
        lines += ["", "| What | Kind | Grade | Last used | Why |", "|---|---|---|---|---|"]
        for h in p["holds"]:
            lines.append(
                f"| {md_text(h['what'])} | {h['kind']} | {h['grade'].capitalize()} "
                f"| {h['last_used'] or '?'} | {md_text(h['why'], 300)} |"
            )
        lines.append("")
    return "\n".join(lines)


SCOPE_FILE = "sessions.json"


def write(data: dict[str, Any], out: Path) -> tuple[Path, Path]:
    out.mkdir(parents=True, exist_ok=True)
    body = json.dumps(data, indent=2) + "\n"
    md = render_md(data)
    for text, name in ((body, SCOPE_FILE), (md, "sessions.md")):
        check_no_secrets(text, name)
    js, mdp = out / SCOPE_FILE, out / "sessions.md"
    js.write_text(body, encoding="utf-8", newline="\n")
    mdp.write_text(md, encoding="utf-8", newline="\n")
    return js, mdp


def read(folder: Path) -> dict[str, Any]:
    path = folder / SCOPE_FILE if folder.is_dir() else folder
    data = json.loads(path.read_text("utf-8"))
    if not isinstance(data, dict) or data.get("kind") != "sessions-scope":
        raise ValueError(f"{path.name}: not written by reflex sessions scope.")
    return data


__all__ = [
    "Incident",
    "People",
    "read",
    "read_incident",
    "read_people",
    "scope",
    "write",
]

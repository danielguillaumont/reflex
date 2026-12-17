"""One folder of Reflex output as one JSON document for Arc, the console (BUILD_PLAN 24.2).

Reads what it finds: Sense alerts, Shadow decisions, React state (actions, asks, ledger), cases,
debt pages, and a race. What it doesn't find is listed under ``not_read``: a missing source is
a gap, never "nothing happened". Every string is cleaned as MCP cleans log text, because most of
it came from logs an attacker can write to. Nothing here makes a network call or writes a file.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timedelta
from importlib.resources import files
from pathlib import Path
from typing import Any

import yaml

from reflex_responder import __version__
from reflex_responder.mcp import UNTRUSTED_NOTE, clean

SCHEMA = 1
# What each kind of output is, and the file that holds it.
SOURCES = {
    "alerts": "alerts.jsonl",
    "decisions": "decisions.jsonl",
    "actions": "actions.json",
    "asks": "asks.json",
    "ledger": "ledger.jsonl",
    "cases": "case.json",
    "debt": "debt.json",
    "race": "race.json",
}
# v5.0: an outbreak's files. Read when present; their absence is a gap only in the Outbreak view,
# so a folder with no outbreak gains no gaps.
OUTBREAK_SOURCES = {
    "exposure": "exposure.json",
    "plan": "plan.json",
    "marks": "marks.jsonl",
    "declaration": "outbreak.json",
    "proofs": "prove-dead.json",
    "outbreak_race": "outbreak-race.json",
}
# v6.0: a third party's files (reflex vendor grants, hunt and loot) or a vendor race. Like the
# outbreak's, their absence is a gap only in the Vendor view.
VENDOR_SOURCES = {
    "grants": "grants.json",
    "hunt": "hunt.json",
    "loot": "loot.jsonl",
    "vendor_race": "vendor-race.json",
}
# v7.0: an agent inventory (reflex agents inventory) or an agent race. A gap only in the Agents
# view.
AGENT_SOURCES = {
    "agents": "agents.json",
    "agent_race": "agent-race.json",
}
# v8.0: phished people's scope, eviction plan and status (reflex sessions), or a session race. A
# gap only in the Sessions view. status.json counts only when its kind says it is one of ours.
SESSION_SOURCES = {
    "sessions_scope": "sessions.json",
    "sessions_evict": "evict.json",
    "sessions_status": "status.json",
    "session_race": "session-race.json",
}
# v9.0: GitHub trusts (reflex trust map), their close plan and status, or a trust race. A gap only
# in the Trust view. Each counts only when its kind says it is one of ours.
TRUST_SOURCES = {
    "trust_map": "trust.json",
    "trust_close": "close.json",
    "trust_status": "close-status.json",
    "trust_race": "trust-race.json",
}
# A race's contender and the policy it ran (race/engine.py); others have no single policy file.
RACE_POLICIES = {
    "react-v3": ("react", "example.yaml"),
    "react-v2": ("race", "policy-v2.yaml"),
    "react-v2-shrunk": ("race", "policy-v2.yaml"),
}
MAX_ROWS = 5000  # per list: a page, not a log store


def _jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in path.read_text("utf-8").splitlines() if x.strip()]


def _json(path: Path) -> Any:
    return json.loads(path.read_text("utf-8"))


def _find(root: Path, name: str) -> list[Path]:
    if root.is_file():
        return [root] if root.name == name else []
    return sorted(p for p in root.rglob(name) if p.is_file())


def _ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _iso(value: datetime | None) -> str | None:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ") if value else None


def _caps(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.is_file():
        return None
    data = yaml.safe_load(path.read_text("utf-8")) or {}
    caps = data.get("caps") if isinstance(data, dict) else None
    return dict(caps) if isinstance(caps, dict) else None


def _race_caps(race: dict[str, Any]) -> dict[str, Any] | None:
    where = RACE_POLICIES.get(str(race.get("settings", {}).get("contender")))
    if where is None:
        return None
    resource = files("reflex_responder").joinpath(*where)
    return _caps(Path(str(resource)))


class Builder:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.read: list[dict[str, Any]] = []
        self.found: dict[str, list[Any]] = {}

    def _load(self, kind: str) -> list[Any]:
        name = (
            SOURCES.get(kind)
            or OUTBREAK_SOURCES.get(kind)
            or VENDOR_SOURCES.get(kind)
            or AGENT_SOURCES.get(kind)
            or SESSION_SOURCES.get(kind)
            or TRUST_SOURCES[kind]
        )
        rows: list[Any] = []
        for path in _find(self.root, name):
            try:
                data = _jsonl(path) if name.endswith(".jsonl") else _json(path)
            except (ValueError, UnicodeDecodeError) as e:
                self.read.append({"file": self._rel(path), "kind": kind, "error": str(e)[:200]})
                continue
            items = data if isinstance(data, list) else [data]
            if kind == "debt" and isinstance(data, dict):
                items = list(data.get("items") or [])
            rows += items
            self.read.append({"file": self._rel(path), "kind": kind, "count": len(items)})
        self.found[kind] = rows[:MAX_ROWS]
        return self.found[kind]

    def _rel(self, path: Path) -> str:
        base = self.root if self.root.is_dir() else self.root.parent
        return path.relative_to(base).as_posix()

    def build(self, policy: Path | None = None) -> dict[str, Any]:
        for kind in SOURCES:
            self._load(kind)
        for kind in (
            *OUTBREAK_SOURCES,
            *VENDOR_SOURCES,
            *AGENT_SOURCES,
            *SESSION_SOURCES,
            *TRUST_SOURCES,
        ):
            self._load(kind)
        races = self.found["race"]
        race = races[0] if races else None
        ob_races = [r for r in self.found["outbreak_race"] if isinstance(r, dict)]
        ob_race = ob_races[0] if ob_races else None
        v_races = [r for r in self.found["vendor_race"] if isinstance(r, dict)]
        v_race = v_races[0] if v_races and not race and not ob_race else None
        a_races = [r for r in self.found["agent_race"] if isinstance(r, dict)]
        a_race = a_races[0] if a_races and not race and not ob_race and not v_race else None
        s_races = [r for r in self.found["session_race"] if isinstance(r, dict)]
        s_race = s_races[0] if s_races and not (race or ob_race or v_race or a_race) else None
        t_races = [
            r
            for r in self.found["trust_race"]
            if isinstance(r, dict) and r.get("kind") == "trust-race"
        ]
        t_race = (
            t_races[0] if t_races and not (race or ob_race or v_race or a_race or s_race) else None
        )
        outbreak = _outbreak(self.found, ob_race, self.found["actions"])
        caps = _caps(policy) if policy else (_race_caps(race) if race else None)
        alerts = self.found["alerts"]
        actions = self.found["actions"]
        timeline = _timeline(race, alerts, actions)
        bundle = {
            "schema": SCHEMA,
            "reflex_version": __version__,
            "title": _t_title(t_race)
            if t_race
            else _s_title(s_race)
            if s_race
            else _a_title(a_race)
            if a_race
            else _v_title(v_race)
            if v_race
            else _title(race, alerts)
            if race or not ob_race
            else _ob_title(ob_race),
            "simulated": race is not None
            or ob_race is not None
            or v_race is not None
            or a_race is not None
            or s_race is not None
            or t_race is not None
            or any(bool(c.get("synthetic")) for c in self.found["cases"]),
            "read": self.read,
            "not_read": [k for k in SOURCES if not self.found[k]],
            "alerts": [_alert(a) for a in alerts],
            "decisions": self.found["decisions"],
            "actions": [_action(a) for a in actions],
            "asks": self.found["asks"],
            "ledger": _ledger(self.found["ledger"]),
            "cases": [_case(c) for c in self.found["cases"]],
            "debt": self.found["debt"],
            "race": _race(race) if race else None,
            "caps": caps,
            "timeline": timeline,
            "lineage": _lineage(race, self.found["decisions"], self.found["asks"], actions),
            "arc": _t_arc(t_race)
            if t_race
            else _s_arc(s_race)
            if s_race
            else _a_arc(a_race)
            if a_race
            else _v_arc(v_race)
            if v_race
            else _ob_arc(ob_race)
            if ob_race and not race
            else _arc(race, alerts, actions, self.found["cases"]),
            "outbreak": outbreak,
            "vendor": _vendor(self.found, v_race),
            "agents": _agents(self.found, a_race),
            "sessions": _sessions(self.found, s_race),
            "trust": _trust(self.found, t_race),
            "untrusted_note": UNTRUSTED_NOTE,
        }
        vendor = bundle["vendor"]
        if isinstance(vendor, dict) and not (race or ob_race or v_race or alerts):
            bundle["title"] = "Third party: " + str(vendor["name"] or "grants")
        agents = bundle["agents"]
        idle = not (race or ob_race or v_race or a_race or alerts or isinstance(vendor, dict))
        if isinstance(agents, dict) and idle:
            bundle["title"] = f"Agents: {len(agents['agents'])} found"
        sessions = bundle["sessions"]
        if isinstance(sessions, dict) and sessions["source"] == "files" and idle and not agents:
            bundle["title"] = f"Sessions: {len(sessions['people'])} people phished"
        trust = bundle["trust"]
        if (
            isinstance(trust, dict)
            and trust["source"] == "files"
            and idle
            and not agents
            and not (isinstance(sessions, dict) and sessions["source"] == "files")
        ):
            bad = sum(bool(t["fails"]) for t in trust["trusts"])
            bundle["title"] = f"Trust: {len(trust['trusts'])} GitHub trusts, {bad} too wide"
        out: dict[str, Any] = _inert(clean(bundle))
        return out


_SCRIPT_SCHEMES = re.compile(r"\b(javascript|vbscript|data)\s*:", re.IGNORECASE)


def _inert(value: Any) -> Any:
    """Past MCP's cleaning: script URL schemes are broken too. The console never makes a link
    from bundle text, but a copied value shouldn't work as one either."""
    if isinstance(value, str):
        return _SCRIPT_SCHEMES.sub(r"\1[:]", value)
    if isinstance(value, list):
        return [_inert(v) for v in value]
    if isinstance(value, dict):
        return {k: _inert(v) for k, v in value.items()}
    return value


def build(root: Path, policy: Path | None = None) -> dict[str, Any]:
    """The bundle for one folder (or one file)."""
    return Builder(root).build(policy)


def dumps(bundle: dict[str, Any]) -> str:
    return json.dumps(bundle, sort_keys=True, separators=(",", ":"))


# -- Pieces --------------------------------------------------------------------------------------


def _title(race: dict[str, Any] | None, alerts: list[dict[str, Any]]) -> str:
    if race:
        s = race.get("settings", {})
        return f"Race: {s.get('attacker')} against {s.get('contender')}, seed {s.get('seed')}"
    if alerts:
        return f"{len(alerts)} alert(s)"
    return "Nothing to show yet"


def _alert(a: dict[str, Any]) -> dict[str, Any]:
    keep = (
        "id", "credential", "principal", "source", "severity", "first_signal", "last_signal",
        "first_event", "detectors", "reasons", "networks",
    )  # fmt: skip
    out = {k: a.get(k) for k in keep}
    out["evidence"] = len(a.get("evidence") or [])
    return out


def _action(a: dict[str, Any]) -> dict[str, Any]:
    keep = (
        "id", "action", "tier", "credential", "principal", "policy", "severity", "status",
        "fires_at", "first_event", "queued_at", "due_at", "approved_at", "applied_at",
        "undone_at", "unresolved", "notes",
    )  # fmt: skip
    return {k: a.get(k) for k in keep}


def _case(c: dict[str, Any]) -> dict[str, Any]:
    keep = ("case_id", "created_at", "credential", "mode", "synthetic", "leaked_at")
    out = {k: c.get(k) for k in keep}
    out["findings"] = len(c.get("findings") or [])
    out["events"] = len(c.get("events") or [])
    return out


def _ledger(rows: list[dict[str, Any]]) -> dict[str, Any]:
    if not rows:
        return {"entries": 0, "head": None, "ops": {}}
    return {
        "entries": len(rows),
        "head": rows[-1].get("hash"),
        "ops": dict(sorted(Counter(str(r.get("op")) for r in rows).items())),
    }


def _race(race: dict[str, Any]) -> dict[str, Any]:
    keep = ("t0", "end", "leaked", "settings", "outcome")
    out = {k: race.get(k) for k in keep}
    out["held"] = race.get("attacker", {}).get("credentials") or []
    out["finished"] = race.get("attacker", {}).get("finished")
    return out


def _timeline(
    race: dict[str, Any] | None, alerts: list[dict[str, Any]], actions: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Every entry has a log time ``t``; an attacker call also has ``d``, when its record could
    be read (None: never delivered, as after a trail is stopped)."""
    out: list[dict[str, Any]] = []
    if race:
        for s in race.get("attacker", {}).get("steps") or []:
            out.append(
                {
                    "t": s.get("t"),
                    "d": s.get("delivered"),
                    "lane": "attacker",
                    "what": "call" if s.get("ok") else "refused",
                    "op": s.get("op"),
                    "credential": s.get("credential"),
                    "stage": s.get("stage"),
                    "made": s.get("made"),
                }
            )
        for n in race.get("reflex") or []:
            out.append(
                {
                    "t": n.get("t"),
                    "lane": "reflex",
                    "what": n.get("what"),
                    "credential": n.get("credential"),
                    "detail": n.get("detail"),
                }
            )
    else:
        for a in alerts:
            out.append(
                {
                    "t": a.get("first_event"),
                    "d": a.get("first_signal"),
                    "lane": "attacker",
                    "what": "first event",
                    "credential": a.get("credential"),
                    "op": ", ".join(a.get("detectors") or []),
                }
            )
            out.append(
                {
                    "t": a.get("first_signal"),
                    "lane": "reflex",
                    "what": "alert",
                    "credential": a.get("credential"),
                    "detail": ", ".join(a.get("detectors") or []),
                }
            )
        for x in actions:
            for n in x.get("notes") or []:
                out.append(
                    {
                        "t": n.get("time"),
                        "lane": "reflex",
                        "what": n.get("event"),
                        "credential": x.get("credential"),
                        "detail": x.get("action"),
                    }
                )
    out = [e for e in out if _ts(e.get("t"))]
    out.sort(key=lambda e: (str(e["t"]), e["lane"]))
    return out[:MAX_ROWS]


def _lineage(
    race: dict[str, Any] | None,
    decisions: list[dict[str, Any]],
    asks: list[dict[str, Any]],
    actions: list[dict[str, Any]],
) -> dict[str, Any]:
    """The leaked credential and what it made, each node with a state: ``live`` (still works,
    as far as Reflex knows), ``contained`` (an applied action), ``asked`` (a human step not yet
    done), ``done`` (a human step marked done), or ``unknown``."""
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def node(ident: str, kind: str, state: str = "unknown") -> None:
        if ident and ident not in nodes:
            nodes[ident] = {"id": ident, "kind": kind, "state": state}

    applied = {a.get("credential") for a in actions if a.get("status") == "applied"}
    if race:
        leaked = str(race.get("leaked") or "")
        survived = set(race.get("outcome", {}).get("survived") or [])
        held = race.get("attacker", {}).get("credentials") or []
        node(leaked, "leaked")
        for c in held:
            node(str(c), "held")
        for s in race.get("attacker", {}).get("steps") or []:
            if s.get("ok") and s.get("made"):
                node(str(s["made"]), "made")
                edges.append({"from": s.get("credential"), "to": s["made"], "op": s.get("op")})
        contested = race.get("outcome", {}).get("contested") or {}
        asked = set(contested.get("footholds_asked") or [])
        for f in contested.get("footholds_left") or []:
            node(str(f), "foothold", "asked" if f in asked else "live")
            edges.append(
                {"from": leaked, "to": f, "op": str(f).split(":", 2)[1] if ":" in f else f}
            )
        for ident, n in nodes.items():
            if n["kind"] == "foothold":
                continue
            n["state"] = "live" if ident in survived else "contained"
    for d in decisions:
        parent = d.get("parent")
        child = d.get("credential")
        if parent and child:
            node(str(parent), "leaked")
            node(str(child), "made")
            edges.append({"from": parent, "to": child, "op": d.get("action")})
    for k in asks:
        child = str(k.get("credential") or "")
        node(child, "foothold" if k.get("parent") else "held")
        if child in nodes:
            nodes[child]["state"] = "done" if k.get("done_at") else "asked"
        if k.get("parent"):
            node(str(k["parent"]), "leaked")
            edges.append({"from": k["parent"], "to": child, "op": k.get("action")})
    for cred in applied:
        if cred in nodes and nodes[cred]["kind"] != "foothold":
            nodes[cred]["state"] = "contained"
    seen = set()
    unique = []
    for e in edges:
        key = (e["from"], e["to"])
        if key not in seen:
            seen.add(key)
            unique.append(e)
    return {"nodes": list(nodes.values()), "edges": unique}


def _arc(
    race: dict[str, Any] | None,
    alerts: list[dict[str, Any]],
    actions: list[dict[str, Any]],
    cases: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """The reflex arc of the incident: each stage's time and grade. A stage with no evidence is
    Unknown, with what would settle it."""

    def stage(name: str, at: datetime | None, note: str, unknown: str) -> dict[str, Any]:
        if at is None:
            return {"stage": name, "at": None, "grade": "unknown", "note": unknown}
        return {"stage": name, "at": _iso(at), "grade": "confirmed", "note": note}

    if race:
        o = race.get("outcome", {})
        t0 = _ts(race.get("t0"))
        steps = race.get("attacker", {}).get("steps") or []
        first = min((t for t in (_ts(s.get("t")) for s in steps) if t), default=None)

        def after(key: str) -> datetime | None:
            secs = o.get(key)
            if t0 is None or secs is None:
                return None
            return t0 + timedelta(seconds=secs)

        return [
            stage("leak", t0, "The race starts with the key in the attacker's hands.", "-"),
            stage("first use", first, "The attacker's first call.", "No attacker call."),
            stage(
                "alert",
                after("seconds_to_alert"),
                "Reflex's first alert on the leak.",
                "No alert: the attacker was never seen.",
            ),
            stage(
                "contain",
                after("seconds_to_contain"),
                "The leaked credential switched off.",
                "The leaked credential was never contained.",
            ),
            stage(
                "dark",
                after("seconds_to_dark"),
                "Nothing the attacker held still worked.",
                "Something the attacker held still worked at the end.",
            ),
        ]
    leaked = min((t for t in (_ts(c.get("leaked_at")) for c in cases) if t), default=None)
    first = min((t for t in (_ts(a.get("first_event")) for a in alerts) if t), default=None)
    alert = min((t for t in (_ts(a.get("first_signal")) for a in alerts) if t), default=None)
    contain = min(
        (t for t in (_ts(a.get("applied_at")) for a in actions) if t),
        default=None,
    )
    return [
        stage(
            "leak",
            leaked,
            "When the secret was exposed, from the case.",
            "Unknown: give reflex explain --leaked-at.",
        ),
        stage("first use", first, "The first event behind an alert.", "No alert read."),
        stage("alert", alert, "Reflex's first alert.", "No alert read."),
        stage(
            "contain",
            contain,
            "The first containment applied.",
            "Nothing applied: no React state, or nothing was due.",
        ),
        stage(
            "dark",
            None,
            "-",
            "Not shown here: run reflex heal verify to prove the old credential dead.",
        ),
    ]


# -- Outbreak (v5.0) -----------------------------------------------------------------------------


def _ob_title(r: dict[str, Any]) -> str:
    return f"Outbreak race: {r.get('contender')}, seed {r.get('seed')}"


def _at(r: dict[str, Any], minute: Any) -> str | None:
    t0 = _ts(r.get("t0"))
    if t0 is None or not isinstance(minute, int):
        return None
    return _iso(t0 + timedelta(minutes=minute))


def _ob_arc(r: dict[str, Any]) -> list[dict[str, Any]]:
    """The arc of an outbreak race: the first poisoned run, the first theft, the IOC, the first
    credential switched off, and the moment nothing stolen still worked."""
    s = r.get("stages") or {}

    def stage(name: str, key: str, note: str, unknown: str) -> dict[str, Any]:
        at = _at(r, s.get(key))
        if at is None:
            return {"stage": name, "at": None, "grade": "unknown", "note": unknown}
        return {"stage": name, "at": at, "grade": "confirmed", "note": note}

    return [
        stage("leak", "first_run", "The first job that ran the poisoned version.", "-"),
        stage("first use", "first_theft", "The worm's first stolen secret.", "Nothing stolen."),
        stage(
            "alert",
            "first_alert",
            "The first alert on a stolen credential, or the IOC going public if that came first.",
            "-",
        ),
        stage(
            "contain",
            "first_contain",
            "The first stolen credential switched off or rotated.",
            "Nothing was switched off or rotated.",
        ),
        stage(
            "dark",
            "all_dead",
            "Nothing stolen still worked, and no pushed workflow was left.",
            "Something stolen still worked at the end.",
        ),
    ]


def _outbreak(
    found: dict[str, list[Any]], race: dict[str, Any] | None, actions: list[dict[str, Any]]
) -> dict[str, Any] | None:
    if race is not None:
        return _outbreak_race(race)
    exposure = next((x for x in found["exposure"] if isinstance(x, dict)), None)
    plan = next((x for x in found["plan"] if isinstance(x, dict)), None)
    if exposure is None and plan is None:
        return None
    gaps = list((exposure or {}).get("gaps") or []) + [
        g for g in (plan or {}).get("gaps") or [] if g not in ((exposure or {}).get("gaps") or [])
    ]
    if plan is None:
        gaps.append("No plan.json: run reflex outbreak plan for the waves.")
    if not found["proofs"]:
        gaps.append("No prove-dead.json read: nothing here is proven dead, only marked.")
    marks = {m.get("credential"): m for m in found["marks"] if isinstance(m, dict)}
    proofs: dict[str, str] = {}
    for pr in found["proofs"]:
        if isinstance(pr, dict):
            for key in (pr.get("credential_id"), pr.get("fingerprint")):
                if key:
                    proofs[str(key)] = str(pr.get("verdict"))
    contained = {a.get("credential") for a in actions if a.get("status") == "applied"}
    rows = {e["credential"]: e for e in (exposure or {}).get("exposures") or []}
    tiles: list[dict[str, Any]] = []
    wave_rows: list[dict[str, Any]] = []
    for w in (plan or {}).get("waves") or []:
        cmds = []
        for c in w.get("credentials") or []:
            cred = c.get("credential")
            st = (
                "dead"
                if proofs.get(cred) == "dead"
                else "live"
                if proofs.get(cred) == "alive"
                else "marked"
                if cred in marks
                else "contained"
                if cred in contained
                else "open"
            )
            tiles.append(
                {
                    "id": cred,
                    "label": c.get("label"),
                    "kind": c.get("kind"),
                    "grade": c.get("grade"),
                    "wave": w.get("wave"),
                    "state": st,
                    "with": c.get("with") or [],
                }
            )
            cmds.append({"credential": cred, "do": c.get("command")})
        wave_rows.append({"wave": w.get("wave"), "credentials": cmds})
    if plan is None:
        for cred, e in sorted(rows.items()):
            tiles.append(
                {
                    "id": cred,
                    "label": e.get("label"),
                    "kind": e.get("kind"),
                    "grade": e.get("grade"),
                    "wave": None,
                    "state": "open",
                    "with": [],
                }
            )
    times = sorted(
        str(v.get("started")) for e in rows.values() for v in e.get("via") or [] if v.get("started")
    )
    spread = [{"at": at, "exposed": n} for n, at in enumerate(times, start=1)]
    decl = next((x for x in found["declaration"] if isinstance(x, dict)), None)
    return {
        "source": "files",
        "name": ((exposure or {}).get("ioc") or {}).get("name") or (plan or {}).get("name"),
        "tiles": tiles,
        "waves": wave_rows,
        "expired": (plan or {}).get("expired") or [],
        "meter": dict(Counter(x["state"] for x in tiles)),
        "spread": spread,
        "declaration": {
            k: decl.get(k) for k in ("id", "reason", "declared_at", "expires_at", "ended_at")
        }
        if decl
        else None,
        "gaps": gaps,
        "outcome": None,
    }


def _outbreak_race(r: dict[str, Any]) -> dict[str, Any]:
    creds: list[dict[str, Any]] = [c for c in r.get("credentials") or [] if isinstance(c, dict)]
    shown = [c for c in creds if c.get("state") != "never stolen"]
    tiles: list[dict[str, Any]] = [
        {
            "id": c.get("id"),
            "label": c.get("kind"),
            "kind": c.get("kind"),
            "grade": "confirmed" if c.get("stolen_at") is not None else "possible",
            "wave": c.get("wave"),
            "state": c.get("state"),
            "with": [],
            "re_stolen": c.get("re_stolen"),
        }
        for c in shown
    ]
    waves = []
    for n, wave in enumerate(r.get("waves") or [], start=1):
        waves.append(
            {
                "wave": n,
                "credentials": [
                    {
                        "credential": x,
                        "do": "clean the pushed workflow"
                        if str(x).startswith("push:")
                        else "contain or rotate, then prove it dead",
                    }
                    for x in wave
                ],
            }
        )
    spread = [
        {
            "at": _at(r, p.get("t")),
            "stolen": p.get("stolen"),
            "live": p.get("live"),
            "pushed": p.get("pushed"),
        }
        for p in r.get("series") or []
        if isinstance(p, dict)
    ]
    return {
        "source": "race",
        "name": _ob_title(r),
        "contender": r.get("contender"),
        "ioc": _at(r, r.get("ioc_minute")),
        "tiles": tiles,
        "waves": waves,
        "expired": [],
        "meter": dict(Counter(str(x["state"]) for x in tiles)),
        "spread": spread,
        "declaration": None,
        "gaps": [],
        "outcome": r.get("outcome"),
    }


# -- v6.0: a third party ------------------------------------------------------------------------


def _v_title(r: dict[str, Any]) -> str:
    return f"Vendor race: {r.get('contender')}, seed {r.get('seed')}"


def _v_arc(r: dict[str, Any]) -> list[dict[str, Any]]:
    """The arc of a vendor race: the theft at the vendor, the first key used, the first alert
    (or the vendor's notice), the first grant or key switched off, and the end."""
    s = r.get("stages") or {}

    def stage(name: str, key: str, note: str, unknown: str) -> dict[str, Any]:
        at = _at(r, s.get(key))
        if at is None:
            return {"stage": name, "at": None, "grade": "unknown", "note": unknown}
        return {"stage": name, "at": at, "grade": "confirmed", "note": note}

    return [
        stage("leak", "theft", "The vendor's tokens are stolen.", "-"),
        stage("first use", "first_use", "The first key from the loot used.", "No key was used."),
        stage(
            "alert",
            "first_alert",
            "The first alert: a stolen key used, a pull or sweep in Salesforce's logs, or the "
            "vendor's notice, whichever came first.",
            "-",
        ),
        stage(
            "contain",
            "first_contain",
            "The first grant blocked or key switched off.",
            "Nothing was blocked or switched off.",
        ),
        stage(
            "dark",
            "all_dead",
            "No grant or stolen key still worked.",
            "Something still worked at the end.",
        ),
    ]


def _vendor(found: dict[str, list[Any]], race: dict[str, Any] | None) -> dict[str, Any] | None:
    if race is not None:
        return _vendor_race(race)
    inv = next((x for x in found["grants"] if isinstance(x, dict)), None)
    hunt = next((x for x in found["hunt"] if isinstance(x, dict)), None)
    loot = [x for x in found["loot"] if isinstance(x, dict) and x.get("reflex_loot") == 1]
    if inv is None and hunt is None and not loot:
        return None
    gaps = list((inv or {}).get("gaps") or []) + list((hunt or {}).get("gaps") or [])
    if inv is None:
        gaps.append("No grants.json: run reflex vendor grants for who holds what.")
    if hunt is None:
        gaps.append("No hunt.json: run reflex vendor hunt on your logs with the advisory.")
    if not found["loot"]:
        gaps.append("No loot.jsonl: run reflex vendor loot on an export of what was taken.")
    grants = [
        {
            "id": g.get("id"),
            "platform": g.get("platform"),
            "name": g.get("name"),
            "owner": g.get("owner"),
            "reach": g.get("reach"),
            "why": g.get("reach_why"),
            "risks": g.get("risks") or [],
            "last_used": g.get("last_used"),
            "enabled": g.get("enabled"),
        }
        for g in (inv or {}).get("grants") or []
        if isinstance(g, dict)
    ]
    hits = [
        {
            "credential": h.get("credential"),
            "grade": h.get("grade"),
            "why": h.get("why") or [],
            "networks": h.get("networks") or [],
            "events": h.get("events"),
            "first": h.get("first"),
            "last": h.get("last"),
        }
        for h in (hunt or {}).get("hits") or []
        if isinstance(h, dict)
    ]
    found_rows = [
        {
            "label": x.get("label"),
            "shown": x.get("display") or x.get("fingerprint"),
            "grade": x.get("grade"),
            "where": x.get("where"),
            "store": x.get("store"),
            "count": x.get("count"),
        }
        for x in loot
    ]
    return {
        "source": "files",
        "name": (hunt or {}).get("advisory"),
        "microsoft_apps": (inv or {}).get("microsoft_apps"),
        "grants": grants,
        "hits": hits,
        "loot": found_rows,
        "gaps": gaps,
        "outcome": None,
    }


def _vendor_race(r: dict[str, Any]) -> dict[str, Any]:
    grants = [
        {
            "id": g.get("id"),
            "platform": g.get("id"),
            "name": g.get("name"),
            "blocked": _at(r, g.get("blocked_at")),
        }
        for g in r.get("grants") or []
        if isinstance(g, dict)
    ]
    keys = [
        {
            "id": k.get("id"),
            "kind": k.get("kind"),
            "origin": k.get("origin"),
            "stolen": _at(r, k.get("stolen_at")),
            "used": _at(r, k.get("used_at")),
            "dead": _at(r, k.get("dead_at")),
            "how": k.get("how"),
        }
        for k in r.get("keys") or []
        if isinstance(k, dict)
    ]
    outcome = {
        k: r.get(k)
        for k in (
            "records_taken",
            "rows_taken",
            "mail_taken",
            "loot",
            "loot_stolen",
            "loot_used",
            "shared_used",
            "minutes_to_all_dead",
            "still_working",
        )
    }
    events = [
        {"at": _at(r, e.get("minute")), "who": e.get("who"), "what": e.get("what")}
        for e in r.get("timeline") or []
        if isinstance(e, dict)
    ]
    return {
        "source": "race",
        "name": f"{r.get('contender')}, seed {r.get('seed')}",
        "grants": grants,
        "keys": keys,
        "events": events,
        "notice": _at(r, r.get("notice")),
        "first_alert": _at(r, r.get("first_alert")),
        "gaps": [],
        "outcome": outcome,
    }


# -- v7.0: AI agents ------------------------------------------------------------------------------


def _at_s(r: dict[str, Any], second: Any) -> str | None:
    t0 = _ts(r.get("t0"))
    if t0 is None or not isinstance(second, int):
        return None
    return _iso(t0 + timedelta(seconds=second))


def _a_title(r: dict[str, Any]) -> str:
    return f"Agent race: {r.get('contender')}, seed {r.get('seed')}"


def _a_arc(r: dict[str, Any]) -> list[dict[str, Any]]:
    """The arc of an agent race: the agent steered, the first credential used, the first
    alert, the first credential switched off, and everything stolen dead."""
    s = r.get("stages") or {}
    first = s.get("steered")

    def stage(name: str, key: str, note: str, unknown: str) -> dict[str, Any]:
        value = s.get(key)
        if key == "all_dead" and isinstance(value, int) and isinstance(first, int):
            value = first + value
        at = _at_s(r, value)
        if at is None:
            return {"stage": name, "at": None, "grade": "unknown", "note": unknown}
        return {"stage": name, "at": at, "grade": "confirmed", "note": note}

    return [
        stage(
            "leak",
            "steered",
            "The agent is steered and hands over what it holds.",
            "The attacker never steered an agent.",
        ),
        stage("first use", "first_use", "The first stolen credential used.", "None was used."),
        stage(
            "alert",
            "first_alert",
            "The first alert that leads to the steered agent.",
            "Nothing alerted: people waited for the report.",
        ),
        stage(
            "contain",
            "first_contain",
            "The first stolen credential switched off.",
            "Nothing stolen was switched off.",
        ),
        stage(
            "dark",
            "all_dead",
            "Nothing stolen still worked.",
            "Something stolen still worked at the end.",
        ),
    ]


def _agents(found: dict[str, list[Any]], race: dict[str, Any] | None) -> dict[str, Any] | None:
    if race is not None:
        return _agent_race(race)
    inv = next((x for x in found["agents"] if isinstance(x, dict)), None)
    if inv is None or inv.get("kind") != "agents":
        return None
    rows = [
        {
            "id": a.get("id"),
            "where": a.get("where"),
            "source": a.get("source"),
            "name": a.get("name"),
            "steered_by": a.get("steered_by"),
            "injectable": bool(a.get("injectable")),
            "token": a.get("token"),
            "triggers": a.get("triggers") or [],
            "holds": [
                {
                    "label": h.get("label"),
                    "shown": h.get("display") or h.get("credential"),
                    "grade": h.get("grade"),
                    "literal": bool(h.get("literal")),
                }
                for h in a.get("holds") or []
                if isinstance(h, dict)
            ],
            "refs": a.get("refs") or [],
            "risks": [r for r in a.get("risks") or [] if isinstance(r, dict)],
        }
        for a in inv.get("agents") or []
        if isinstance(a, dict)
    ]
    return {"source": "files", "agents": rows, "gaps": list(inv.get("gaps") or [])}


def _agent_race(r: dict[str, Any]) -> dict[str, Any]:
    creds = [
        {
            "id": c.get("id"),
            "kind": c.get("kind"),
            "origin": c.get("origin"),
            "stolen": _at_s(r, c.get("stolen_at")),
            "used": _at_s(r, c.get("used_at")),
            "dead": _at_s(r, c.get("dead_at")),
            "down": [
                [_at_s(r, d[0]), _at_s(r, d[1])]
                for d in c.get("down") or []
                if isinstance(d, list) and len(d) == 2
            ],
            "how": c.get("how"),
        }
        for c in r.get("credentials") or []
        if isinstance(c, dict)
    ]
    footholds = [
        {
            "id": f.get("id"),
            "by": f.get("by"),
            "made": _at_s(r, f.get("made_at")),
            "removed": _at_s(r, f.get("removed_at")),
        }
        for f in r.get("footholds_made") or []
        if isinstance(f, dict)
    ]
    outcome = {
        k: r.get(k)
        for k in (
            "keys_stolen",
            "keys_used",
            "aws_used",
            "attacker_minutes",
            "footholds",
            "footholds_left",
            "false_containments",
            "outsider_alerts",
            "seconds_to_all_dead",
            "still_working",
        )
    }
    events = [
        {"at": _at_s(r, e.get("second")), "who": e.get("who"), "what": e.get("what")}
        for e in r.get("timeline") or []
        if isinstance(e, dict)
    ]
    false = [
        {
            "agent": x.get("agent"),
            "at": _at_s(r, x.get("at")),
            "undone": _at_s(r, x.get("undone_at")),
        }
        for x in r.get("false") or []
        if isinstance(x, dict)
    ]
    return {
        "source": "race",
        "name": f"{r.get('contender')}, seed {r.get('seed')}",
        "agents": [a for a in r.get("agents_run") or [] if isinstance(a, dict)],
        "credentials": creds,
        "footholds": footholds,
        "false": false,
        "events": events,
        "steered": _at_s(r, r.get("steered_at")),
        "first_alert": _at_s(r, r.get("first_alert")),
        "gaps": [],
        "outcome": outcome,
    }


# -- v8.0: sessions -------------------------------------------------------------------------------


def _at_m(r: dict[str, Any], minute: Any) -> str | None:
    t0 = _ts(r.get("t0"))
    if t0 is None or not isinstance(minute, int):
        return None
    return _iso(t0 + timedelta(minutes=minute))


def _s_title(r: dict[str, Any]) -> str:
    return f"Session race: {r.get('contender')}, seed {r.get('seed')}"


def _s_arc(r: dict[str, Any]) -> list[dict[str, Any]]:
    """The arc of a session race: the first phish, the first foothold past the session, the
    first alert, the first eviction step, and everyone evicted."""
    s = r.get("stages") or {}
    made: list[int] = [
        int(f["at"])
        for v in r.get("victims") or []
        if isinstance(v, dict)
        for f in v.get("footholds") or []
        if isinstance(f, dict) and f.get("kind") != "session" and isinstance(f.get("at"), int)
    ]
    marks = {**s, "first_use": min(made, default=s.get("first_phish"))}

    def stage(name: str, key: str, note: str, unknown: str) -> dict[str, Any]:
        at = _at_m(r, marks.get(key))
        if at is None:
            return {"stage": name, "at": None, "grade": "unknown", "note": unknown}
        return {"stage": name, "at": at, "grade": "confirmed", "note": note}

    return [
        stage(
            "leak", "first_phish", "A person approves the attacker's code.", "Nobody was phished."
        ),
        stage(
            "first use",
            "first_use",
            "The first foothold past the session: a device, a method, a token.",
            "Nothing was used.",
        ),
        stage(
            "alert",
            "first_alert",
            "The first alert on a phished person.",
            "Nothing alerted: people waited for a report.",
        ),
        stage("contain", "first_step", "The first eviction step.", "Nobody took a step."),
        stage(
            "dark",
            "all_evicted",
            "Every phished person evicted.",
            "Something still worked at the end.",
        ),
    ]


def _kind(found: dict[str, list[Any]], source: str, kind: str) -> dict[str, Any] | None:
    return next((x for x in found[source] if isinstance(x, dict) and x.get("kind") == kind), None)


def _sessions(found: dict[str, list[Any]], race: dict[str, Any] | None) -> dict[str, Any] | None:
    if race is not None:
        return _session_race(race)
    scope = _kind(found, "sessions_scope", "sessions-scope")
    if scope is None:
        return None
    plan = _kind(found, "sessions_evict", "sessions-evict")
    status = _kind(found, "sessions_status", "sessions-status")
    raw = scope.get("incident")
    incident: dict[str, Any] = raw if isinstance(raw, dict) else {}
    people = [
        {
            "person": p.get("person"),
            "grade": p.get("grade"),
            "phished": [
                {k: x.get(k) for k in ("at", "provider", "how", "ip", "app", "grade")}
                for x in p.get("phished") or []
                if isinstance(x, dict)
            ],
            "holds": [
                {
                    k: h.get(k)
                    for k in (
                        "id",
                        "kind",
                        "provider",
                        "what",
                        "grade",
                        "first",
                        "last_used",
                        "why",
                    )
                }
                for h in p.get("holds") or []
                if isinstance(h, dict)
            ],
        }
        for p in scope.get("people") or []
        if isinstance(p, dict)
    ]
    steps = [
        {
            k: x.get(k)
            for k in ("id", "person", "provider", "kind", "what", "how", "done_at", "reopened")
        }
        for x in (plan or {}).get("steps") or []
        if isinstance(x, dict)
    ]
    gaps: list[str] = []
    for src in (scope, plan or {}, status or {}):
        gaps += [str(g) for g in src.get("gaps") or [] if str(g) not in gaps]
    return {
        "source": "files",
        "incident": {k: incident.get(k) for k in ("name", "from", "to", "networks")},
        "people": people,
        "steps": steps,
        "planned": plan is not None,
        "over": status.get("over") if status else None,
        "gaps": gaps,
    }


def _session_race(r: dict[str, Any]) -> dict[str, Any]:
    victims: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    for v in r.get("victims") or []:
        if not isinstance(v, dict):
            continue
        who = v.get("person")
        row: dict[str, Any] = {
            "person": who,
            "lure": v.get("lure"),
            "phished": _at_m(r, v.get("phished_at")),
            "evicted": _at_m(r, v.get("evicted_at")),
            "footholds": [
                {"kind": f.get("kind"), "at": _at_m(r, f.get("at")), "end": _at_m(r, f.get("end"))}
                for f in v.get("footholds") or []
                if isinstance(f, dict)
            ],
            "steps": [
                {"kind": x.get("kind"), "at": _at_m(r, x.get("at"))}
                for x in v.get("steps") or []
                if isinstance(x, dict)
            ],
            "reentries": [
                {"at": _at_m(r, x.get("at")), "how": x.get("how")}
                for x in v.get("reentries") or []
                if isinstance(x, dict)
            ],
        }
        victims.append(row)
        events.append(
            {
                "at": row["phished"],
                "who": "attacker",
                "what": f"{who} approves the attacker's {v.get('lure')} device code",
            }
        )
        events += [
            {"at": f["at"], "who": "attacker", "what": f"{who}: {f['kind']}"}
            for f in row["footholds"]
            if f["kind"] != "session"
        ]
        events += [
            {"at": x["at"], "who": "people", "what": f"{who}: {x['kind']}"} for x in row["steps"]
        ]
        events += [
            {"at": x["at"], "who": "attacker", "what": f"{who}: {x['how']}"}
            for x in row["reentries"]
        ]
    alerts = [
        {"at": _at_m(r, a.get("at")), "person": a.get("person"), "what": a.get("what")}
        for a in r.get("alerts") or []
        if isinstance(a, dict)
    ]
    events += [
        {"at": a["at"], "who": "reflex", "what": f"alert on {a['person']}: {a['what']}"}
        for a in alerts
    ]
    outcome = {
        k: r.get(k)
        for k in (
            "people",
            "lures",
            "phished",
            "phished_by",
            "attacker_hours",
            "uses_after_reset",
            "reentries",
            "footholds_made",
            "footholds_left",
            "false_alerts",
            "blocked_benign",
            "minutes_to_all_evicted",
            "still_working",
        )
    }
    return {
        "source": "race",
        "name": f"{r.get('contender')}, seed {r.get('seed')}",
        "contender": r.get("contender"),
        "org": r.get("org") if isinstance(r.get("org"), dict) else {},
        "victims": victims,
        "alerts": alerts,
        "first_alert": _at_m(r, (r.get("stages") or {}).get("first_alert")),
        "events": sorted(events, key=lambda e: str(e["at"] or "")),
        "gaps": [],
        "outcome": outcome,
    }


# -- v9.0: trust ---------------------------------------------------------------------------------


FOOTHOLD_TEXT = {
    "access-key": "an access key on a user of its own",
    "role": "a role of its own",
    "trust": "a trust to its own owner",
}


def _t_title(r: dict[str, Any]) -> str:
    return f"Trust race: {r.get('attacker')} against {r.get('contender')}, seed {r.get('seed')}"


def _t_arc(r: dict[str, Any]) -> list[dict[str, Any]]:
    """The arc of a trust race: the way in, the first mint, the first alert, the first close
    step, and closed."""
    s = r.get("stages") or {}
    bad = [
        int(m["at"])
        for m in r.get("mint_log") or []
        if isinstance(m, dict) and not m.get("legit") and isinstance(m.get("at"), int)
    ]
    marks = {**s, "first_mint": min(bad, default=None)}

    def stage(name: str, key: str, note: str, unknown: str) -> dict[str, Any]:
        at = _at_m(r, marks.get(key))
        if at is None:
            return {"stage": name, "at": None, "grade": "unknown", "note": unknown}
        return {"stage": name, "at": at, "grade": "confirmed", "note": note}

    return [
        stage("leak", "attack", "The attacker's way in: a token, a pull request, a name.", "-"),
        stage(
            "first use",
            "first_mint",
            "The first role a GitHub token minted into for the attacker.",
            "No trust accepted the attacker.",
        ),
        stage("alert", "first_alert", "The first alert on the attacker.", "Nothing alerted."),
        stage("contain", "first_step", "The first step: a revoke or a narrowing.", "No step."),
        stage(
            "dark",
            "closed",
            "Nothing works and no trust mints for the attacker.",
            "Something still worked, or could still mint, at the end.",
        ),
    ]


def _spans(r: dict[str, Any], rows: Any) -> list[dict[str, Any]]:
    """Back-to-back sessions merged into the spans the attacker had a role."""
    out: list[list[int]] = []
    for x in sorted(
        (x for x in rows or [] if isinstance(x, dict) and isinstance(x.get("at"), int)),
        key=lambda x: int(x["at"]),
    ):
        a, b = int(x["at"]), int(x.get("end") or x["at"])
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return [{"at": _at_m(r, a), "end": _at_m(r, b)} for a, b in out]


def _trust(found: dict[str, list[Any]], race: dict[str, Any] | None) -> dict[str, Any] | None:
    if race is not None:
        return _trust_race(race)
    tmap = _kind(found, "trust_map", "trust-map")
    if tmap is None:
        return None
    plan = _kind(found, "trust_close", "trust-close")
    status = _kind(found, "trust_status", "trust-status")
    trusts = [
        {
            "id": t.get("id"),
            "name": t.get("name"),
            "provider": t.get("provider"),
            "target": t.get("target"),
            "reach": t.get("reach"),
            "flags": t.get("flags") or [],
            "fails": t.get("fails") or [],
            "warns": t.get("warns") or [],
            "patterns": [s.get("pattern") for s in t.get("subjects") or [] if isinstance(s, dict)],
            "seen": [
                {k: s.get(k) for k in ("subject", "exchanges", "refused", "last", "networks")}
                for s in t.get("seen") or []
                if isinstance(s, dict)
            ],
            "narrowed": {
                k: (t.get("narrowed") or {}).get(k) for k in ("subjects", "todo", "condition")
            },
        }
        for t in tmap.get("trusts") or []
        if isinstance(t, dict)
    ]
    steps = [
        {k: x.get(k) for k in ("id", "trust", "provider", "kind", "how", "done_at", "reopened")}
        for x in (plan or {}).get("steps") or []
        if isinstance(x, dict)
    ]
    gaps: list[str] = []
    for src in (tmap, plan or {}, status or {}):
        gaps += [str(g) for g in src.get("gaps") or [] if str(g) not in gaps]
    return {
        "source": "files",
        "trusts": trusts,
        "other": len(tmap.get("other") or []),
        "steps": steps,
        "planned": plan is not None,
        "held": status.get("held") if status else None,
        "gaps": gaps,
    }


def _trust_race(r: dict[str, Any]) -> dict[str, Any]:
    mints = [m for m in r.get("mint_log") or [] if isinstance(m, dict)]
    trusts: list[dict[str, Any]] = []
    for t in r.get("trusts") or []:
        if not isinstance(t, dict):
            continue
        mine = [m for m in mints if m.get("role") == t.get("name") and not m.get("legit")]
        trusts.append(
            {
                "name": t.get("name"),
                "reach": t.get("reach"),
                "trust": t.get("trust") or [],
                "narrowed": t.get("narrowed") or [],
                "closed": _at_m(r, t.get("closed_at")),
                "working": _spans(r, t.get("sessions")),
                "footholds": [
                    {
                        "kind": f.get("kind"),
                        "at": _at_m(r, f.get("at")),
                        "end": _at_m(r, f.get("end")),
                    }
                    for f in t.get("footholds") or []
                    if isinstance(f, dict)
                ],
                "revokes": [_at_m(r, x) for x in t.get("revokes") or []],
                "mints": len(mine),
                "after_revoke": sum(bool(m.get("after_revoke")) for m in mine),
                "subjects": sorted({str(m.get("subject")) for m in mine}),
            }
        )
    events: list[dict[str, Any]] = []
    firsts: set[tuple[Any, Any]] = set()
    for m in mints:
        key = (m.get("role"), m.get("subject"))
        if m.get("legit") or key in firsts:
            continue
        firsts.add(key)
        events.append(
            {
                "at": _at_m(r, m.get("at")),
                "who": "attacker",
                "what": f"{m.get('subject')} mints into {m.get('role')}",
            }
        )
    for t in trusts:
        events += [
            {
                "at": f["at"],
                "who": "attacker",
                "what": f"{t['name']}: makes {FOOTHOLD_TEXT.get(str(f['kind']), f['kind'])}",
            }
            for f in t["footholds"]
        ]
    for x in r.get("refused") or []:
        if isinstance(x, dict):
            events.append(
                {
                    "at": _at_m(r, x.get("at")),
                    "who": "people",
                    "what": f"deploy refused: {x.get('subject')} into {x.get('role')}",
                }
            )
    alerts = [
        {
            "at": _at_m(r, a.get("at")),
            "role": a.get("role"),
            "what": a.get("detector"),
            "severity": a.get("severity"),
            "legit": bool(a.get("legit")),
            "subject": a.get("subject"),
        }
        for a in r.get("alert_log") or []
        if isinstance(a, dict)
    ]
    events += [
        {
            "at": a["at"],
            "who": "reflex",
            "what": f"{a['severity']} alert, {a['what']}: {a['subject']} into {a['role']}"
            + (" (the org's own deploy)" if a["legit"] else ""),
        }
        for a in alerts
    ]
    events += [
        {
            "at": _at_m(r, x.get("at")),
            "who": "people",
            "what": f"{x.get('action')} {x.get('role') or ''}".strip(),
        }
        for x in r.get("steps") or []
        if isinstance(x, dict)
    ]
    outcome = {
        k: r.get(k)
        for k in (
            "attacker",
            "contender",
            "roles",
            "roles_reached",
            "attacker_hours",
            "mints",
            "mints_after_revoke",
            "revokes",
            "footholds_made",
            "footholds_left",
            "alerts",
            "false_alerts",
            "deploys_refused",
            "trusts_closed",
            "minutes_to_closed",
        )
    }
    return {
        "source": "race",
        "name": f"{r.get('attacker')} against {r.get('contender')}, seed {r.get('seed')}",
        "trusts": trusts,
        "alerts": alerts,
        "attack": _at_m(r, (r.get("stages") or {}).get("attack")),
        "first_alert": _at_m(r, (r.get("stages") or {}).get("first_alert")),
        "events": sorted(events, key=lambda e: str(e["at"] or ""))[:MAX_ROWS],
        "gaps": [],
        "outcome": outcome,
    }

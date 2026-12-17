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
        name = SOURCES[kind]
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
        races = self.found["race"]
        race = races[0] if races else None
        caps = _caps(policy) if policy else (_race_caps(race) if race else None)
        alerts = self.found["alerts"]
        actions = self.found["actions"]
        timeline = _timeline(race, alerts, actions)
        bundle = {
            "schema": SCHEMA,
            "reflex_version": __version__,
            "title": _title(race, alerts),
            "simulated": race is not None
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
            "arc": _arc(race, alerts, actions, self.found["cases"]),
            "untrusted_note": UNTRUSTED_NOTE,
        }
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

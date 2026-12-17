"""Evict a phished person's attacker in an order that holds, and prove it (BUILD_PLAN 28.2 goal 3).

Per person and provider, the steps go in this order, because each later one is undone by an
earlier one left open:

- Entra: delete each device (its Primary Refresh Token survives the reset and the revoke), remove
  each method the attacker added, revoke sign-in sessions, reset the password.
- GitHub: revoke each OAuth authorisation, then review what it pushed.
- AWS: delete the person's Identity Center sessions, then end each role session.

Reflex takes none of these steps: it prints them, records each one a person marks done, and
refuses a step while an earlier one is open. ``status`` reads logs from after the marks: a
device, session, token or role used again reopens its step and every step after it, and a
provider with no logs after its last mark is a gap, never "quiet".
"""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime
from pathlib import Path
from typing import Any

from reflex_responder import __version__
from reflex_responder.sanitize import check_no_secrets
from reflex_responder.sessions import scope as ss
from reflex_responder.sessions import signins as si
from reflex_responder.text import defanged, md_text

SCHEMA = 1
PLAN_FILE = "evict.json"
STATUS_FILE = "status.json"
PROVIDERS = ("entra", "github", "aws")
SOURCE = {"entra": "entra-signins", "github": "github-audit", "aws": "identity-center"}

# What each step is, and how a person takes it. TODO(verify): each console path and command
# against current docs; Graph DELETE /devices/{id} takes the device's object ID.
HOW = {
    "delete-device": "Delete device {what} ({target}) in Entra (Devices > All devices), or "
    "Remove-MgDevice -DeviceId '{target}'. First: a device's token outlives everything else.",
    "remove-method": "Remove the {what} added at {first} from the person's authentication "
    "methods (Users > the person > Authentication methods).",
    "revoke-sessions": "Revoke the person's sign-in sessions: Revoke-MgUserSignInSession "
    "-UserId '{person}' (Graph POST /users/{{id}}/revokeSignInSessions). Refresh tokens and "
    "browser sessions end within minutes; a device's token does not, so devices go first.",
    "reset-password": "Reset the person's password and confirm the methods left are theirs.",
    "revoke-oauth": "Revoke the {what} authorisation: the person under Settings > "
    "Applications > Authorized OAuth Apps, or an org owner for a SAML-authorised credential.",
    "review-pushes": "Review what the token pushed and every workflow change from {first} to "
    "{last}: GhostAction-style tokens plant credential stealers in workflows.",
    "delete-portal-sessions": "Delete the person's active sessions in IAM Identity Center "
    "(Users > the person > Active sessions).",
    "end-role-sessions": "End the {what} role session: revoke the permission set role's active "
    "sessions, or wait out its session duration. Treat what it could read as exposed.",
}
ORDER = {
    "entra": ("delete-device", "remove-method", "revoke-sessions", "reset-password"),
    "github": ("revoke-oauth", "review-pushes"),
    "aws": ("delete-portal-sessions", "end-role-sessions"),
}
FROM_HOLD = {
    "device": "delete-device",
    "method": "remove-method",
    "oauth-token": "revoke-oauth",
    "role-session": "end-role-sessions",
}


def _step(
    n: int,
    person: str,
    provider: str,
    kind: str,
    *,
    target: str | None,
    what: str,
    hold: dict[str, Any] | None,
) -> dict[str, Any]:
    fill = {
        "what": what,
        "target": (target or "").split(":", 1)[-1],
        "person": person,
        "first": (hold or {}).get("first") or "?",
        "last": (hold or {}).get("last_used") or "?",
    }
    return {
        "id": str(n),
        "person": person,
        "provider": provider,
        "kind": kind,
        "target": target,
        "what": what,
        "how": defanged(HOW[kind].format(**fill), 400),
        "done_at": None,
        "reason": None,
        "reopened": None,
    }


def plan(scope: dict[str, Any]) -> dict[str, Any]:
    """``evict.json``: per person, per provider, the steps in the order that holds."""
    steps: list[dict[str, Any]] = []
    for p in scope["people"]:
        person = str(p["person"])
        by: dict[str, list[dict[str, Any]]] = {x: [] for x in PROVIDERS}
        holds = p["holds"]
        providers = {h["provider"] for h in holds} | {
            ph["provider"] for ph in p["phished"] if ph["provider"] in PROVIDERS
        }
        for prov in PROVIDERS:
            if prov not in providers:
                continue
            for kind in ORDER[prov]:
                if kind in FROM_HOLD.values():
                    for h in holds:
                        if FROM_HOLD.get(h["kind"]) == kind:
                            by[prov].append(
                                {"kind": kind, "target": h["id"], "what": h["what"], "hold": h}
                            )
                elif kind == "review-pushes":
                    for h in holds:
                        if h["kind"] == "oauth-token":
                            by[prov].append(
                                {"kind": kind, "target": h["id"], "what": h["what"], "hold": h}
                            )
                elif kind == "delete-portal-sessions":
                    if any(h["kind"] in ("portal-session", "role-session") for h in holds):
                        portal = next((h for h in holds if h["kind"] == "portal-session"), None)
                        by[prov].append(
                            {
                                "kind": kind,
                                "target": portal["id"] if portal else None,
                                "what": "Identity Center sessions",
                                "hold": portal,
                            }
                        )
                elif kind == "revoke-sessions":
                    by[prov].append(
                        {"kind": kind, "target": None, "what": "sign-in sessions", "hold": None}
                    )
                elif kind == "reset-password" and any(
                    ph["provider"] in ("entra", "incident") for ph in p["phished"]
                ):
                    by[prov].append(
                        {"kind": kind, "target": None, "what": "password", "hold": None}
                    )
        for prov in PROVIDERS:
            for s in by[prov]:
                steps.append(
                    _step(
                        len(steps) + 1,
                        person,
                        prov,
                        s["kind"],
                        target=s["target"],
                        what=s["what"],
                        hold=s["hold"],
                    )
                )
    return {
        "schema": SCHEMA,
        "kind": "sessions-evict",
        "reflex_version": __version__,
        "incident": scope["incident"],
        "holds": {h["id"]: h for p in scope["people"] for h in p["holds"]},
        "sessions": {
            p["person"]: sorted(h["id"] for h in p["holds"] if h["kind"] == "session")
            for p in scope["people"]
        },
        "gaps": list(scope["gaps"]),
        "steps": steps,
    }


def _open(step: dict[str, Any]) -> bool:
    return step["done_at"] is None or step["reopened"] is not None


def _chain(data: dict[str, Any], step: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        s
        for s in data["steps"]
        if s["person"] == step["person"] and s["provider"] == step["provider"]
    ]


def mark(folder: Path, step_id: str, reason: str, at: datetime) -> dict[str, Any]:
    """Record a step done. Refuses while an earlier step of the same person and provider is
    open: deleting a device after revoking sessions lets the device back in."""
    if not reason.strip():
        raise ValueError("say how it was done (--reason).")
    data = read(folder)
    step: dict[str, Any] | None = next((s for s in data["steps"] if s["id"] == step_id), None)
    if step is None:
        raise ValueError(f"no step {step_id!r} in {PLAN_FILE}.")
    chain = _chain(data, step)
    earlier = [s for s in chain[: chain.index(step)] if _open(s)]
    if earlier:
        first = earlier[0]
        raise ValueError(
            f"step {first['id']} ({first['kind']}: {first['what']}) is still open, and it "
            f"undoes step {step_id} if left: do it first."
        )
    step["done_at"] = at.isoformat()
    step["reason"] = defanged(reason, 300)
    step["reopened"] = None
    _save(data, folder)
    return step


def _used_after(
    step: dict[str, Any], data: dict[str, Any], records: si.Records, people: ss.People
) -> str | None:
    """Evidence that what a done step switched off was used after it, or None."""
    done = datetime.fromisoformat(str(step["done_at"]))
    person, kind = step["person"], step["kind"]
    target = str(step["target"] or "")
    # Only the incident's networks: a Confirmed foothold's networks include the person's own
    # (the device code sign-in they approved came from home).
    nets = [ipaddress.ip_network(n, strict=False) for n in data["incident"].get("networks") or []]

    def bad(ip: str | None) -> bool:
        try:
            return bool(ip) and any(ipaddress.ip_address(str(ip)) in n for n in nets)
        except ValueError:
            return False

    if kind == "delete-device":
        dev = target.split(":", 1)[1]
        seen = next((s for s in records.signins if s.device == dev and s.ok and s.at > done), None)
        return f"device {dev} signed in at {seen.at.isoformat()}" if seen else None
    if kind in ("revoke-sessions", "reset-password"):
        sessions = {x.split(":", 1)[1] for x in data["sessions"].get(person, [])}
        for s in records.signins:
            if s.at <= done or not s.ok or people.entra(s.user_id, s.upn) != person:
                continue
            if kind == "revoke-sessions" and s.session in sessions:
                return f"session {s.session} used at {s.at.isoformat()}"
            if bad(s.ip):
                return f"a sign-in from {s.ip} at {s.at.isoformat()}"
        return None
    if kind == "remove-method":
        again = next(
            (
                m
                for m in records.methods
                if m.op == "register"
                and m.at > done
                and bad(m.ip)
                and people.entra(m.user_id, m.upn) == person
            ),
            None,
        )
        return (
            f"security info registered again from {again.ip} at {again.at.isoformat()}"
            if again
            else None
        )
    if kind == "revoke-oauth":
        tok = target.split(":", 1)[1]
        use = next((x for x in records.tokens if x.token == tok and x.at > done), None)
        return f"the token was used at {use.at.isoformat()}" if use else None
    if kind in ("delete-portal-sessions", "end-role-sessions"):
        role = (
            target.split(":")[1] if kind == "end-role-sessions" and target.count(":") >= 2 else None
        )
        for a in records.sso:
            if a.at <= done or not a.ok or people.aws(a.user_id) != person:
                continue
            if not bad(a.ip):
                continue
            if role is None or f"{a.account}/{a.role}" == role:
                return f"Identity Center used from {a.ip} at {a.at.isoformat()}"
        return None
    return None  # review-pushes: nothing in the logs says it is done


def status(folder: Path, records: si.Records, people: ss.People | None = None) -> dict[str, Any]:
    """Is the eviction over? Every step marked, nothing switched off used again in the logs
    given, and every provider's logs reach past its last mark. Writes status.json and
    updates each step's ``reopened``."""
    data = read(folder)
    ppl = people or ss.People()
    reopened: list[dict[str, Any]] = []
    for prov_chain in _chains(data):
        broken = False
        for s in prov_chain:
            if broken and s["done_at"] is not None:
                s["reopened"] = "an earlier step was reopened"
                continue
            if s["done_at"] is None:
                continue
            ev = _used_after(s, data, records, ppl)
            s["reopened"] = defanged(ev, 300) if ev else None
            if ev:
                broken = True
                reopened.append(s)
    gaps: list[str] = []
    for prov in PROVIDERS:
        marks = [
            datetime.fromisoformat(str(s["done_at"]))
            for s in data["steps"]
            if s["provider"] == prov and s["done_at"] is not None
        ]
        if not marks:
            continue
        last = records.last(SOURCE[prov])
        if last is None:
            gaps.append(f"no {SOURCE[prov]} logs after the marks: reuse can't be ruled out")
        elif last < max(marks):
            gaps.append(
                f"{SOURCE[prov]} logs end at {last.isoformat()}, before the last mark at "
                f"{max(marks).isoformat()}: read later logs"
            )
    open_steps = [s for s in data["steps"] if _open(s)]
    over = not open_steps and not gaps
    _save(data, folder)
    result = {
        "schema": SCHEMA,
        "kind": "sessions-status",
        "over": over,
        "steps": len(data["steps"]),
        "open": [s["id"] for s in open_steps],
        "reopened": [{"id": s["id"], "why": s["reopened"]} for s in reopened],
        "gaps": gaps,
    }
    body = json.dumps(result, indent=2) + "\n"
    check_no_secrets(body, STATUS_FILE)
    (folder / STATUS_FILE).write_text(body, encoding="utf-8", newline="\n")
    return result


def _chains(data: dict[str, Any]) -> list[list[dict[str, Any]]]:
    seen: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for s in data["steps"]:
        seen.setdefault((s["person"], s["provider"]), []).append(s)
    return list(seen.values())


def render_md(data: dict[str, Any]) -> str:
    lines = [
        f"# Eviction: {md_text(data['incident']['name'])}",
        "",
        "Take the steps of each person and provider in order: `reflex sessions mark STEP "
        "--reason ...` refuses one while an earlier one is open. Then `reflex sessions status` "
        "with logs from after the last mark. Reflex takes none of these steps itself.",
        "",
    ]
    if data["gaps"]:
        lines += ["## Gaps", "", *[f"- {md_text(g, 300)}" for g in data["gaps"]], ""]
    person = None
    for s in data["steps"]:
        if s["person"] != person:
            person = s["person"]
            lines += [
                f"## {md_text(person)}",
                "",
                "| Step | Provider | Do | State |",
                "|---|---|---|---|",
            ]
        state = (
            f"reopened: {md_text(s['reopened'])}"
            if s["reopened"]
            else f"done {s['done_at']}"
            if s["done_at"]
            else "open"
        )
        lines.append(f"| {s['id']} | {s['provider']} | {md_text(s['how'], 400)} | {state} |")
        if s is data["steps"][-1] or data["steps"][data["steps"].index(s) + 1]["person"] != person:
            lines.append("")
    return "\n".join(lines)


def _save(data: dict[str, Any], folder: Path) -> None:
    body = json.dumps(data, indent=2) + "\n"
    md = render_md(data)
    for text, name in ((body, PLAN_FILE), (md, "evict.md")):
        check_no_secrets(text, name)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / PLAN_FILE).write_text(body, encoding="utf-8", newline="\n")
    (folder / "evict.md").write_text(md, encoding="utf-8", newline="\n")


def write(data: dict[str, Any], folder: Path) -> Path:
    _save(data, folder)
    return folder / "evict.md"


def read(folder: Path) -> dict[str, Any]:
    data = json.loads((folder / PLAN_FILE).read_text("utf-8"))
    if not isinstance(data, dict) or data.get("kind") != "sessions-evict":
        raise ValueError(f"{PLAN_FILE}: not written by reflex sessions plan.")
    return data


__all__ = ["mark", "plan", "read", "status", "write"]

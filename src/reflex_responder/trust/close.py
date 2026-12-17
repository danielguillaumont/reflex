"""Close a trust in an order that holds, and prove it (BUILD_PLAN 29.2, goal 4).

There is no key to rotate. Per trust, the steps go in this order, because each later one is
undone by an earlier one left open:

- AWS role: narrow the trust policy (so nothing new can be minted), then revoke the role's
  sessions issued before (revoking first lets the attacker mint a fresh one), then review what
  those sessions made.
- Entra application: delete or narrow the federated credential, then wait out the tokens it
  issued (they can't be revoked), then review the application's sign-ins and changes.

Reflex takes none of these steps: it prints them, records each one a person marks done, and
refuses a step while an earlier one is open. ``status`` reads logs from after the marks: an
exchange the narrowed trust wouldn't allow reopens the narrowing; an older session used after
the revoke reopens the revoke; a provider with no logs after its last mark is a gap, never
"quiet".
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from reflex_responder import __version__
from reflex_responder.models import Event, Result
from reflex_responder.sanitize import check_no_secrets
from reflex_responder.sense.logs import Made
from reflex_responder.text import defanged, md_own, md_text
from reflex_responder.trust import github as gh
from reflex_responder.trust.exchanges import Exchange

SCHEMA = 1
PLAN_FILE = "close.json"
STATUS_FILE = "close-status.json"
SOURCE = {"aws": "CloudTrail", "entra": "Entra service principal sign-ins"}

# TODO(verify): the console paths, and the access token lifetime for a federated client
# credential (Entra's default access token lifetime is 60 to 90 minutes).
HOW = {
    "narrow-trust": "Replace the GitHub statement in role {name}'s trust policy with the narrowed "
    "condition below: aws iam update-assume-role-policy --role-name '{name}' "
    "--policy-document file://trust-policy.json. First: while the trust is open, a revoked "
    "session is minted again in seconds.",
    "remove-trust": "Remove the GitHub statement from role {name}'s trust policy (or delete the "
    "role): {why}.",
    "revoke-sessions": "Revoke role {name}'s sessions issued before the trust was narrowed: "
    "reflex react's aws.revoke_role_sessions, or IAM > Roles > {name} > Revoke active sessions.",
    "review-made": "Review what role {name}'s sessions made from {first} to {last}: {made}. "
    "Each is a foothold the narrowed trust doesn't end.",
    "narrow-credential": "Delete federated credential {credential} of application {name}: "
    "az ad app federated-credential delete --id '{target}' --federated-credential-id "
    "'{credential}'; add back only the narrowed credentials below.",
    "wait-out-tokens": "Wait out the tokens it issued: an access token from a federated "
    "credential can't be revoked and lasts up to about 90 minutes. Mark this once that has "
    "passed since the credential was deleted.",
    "review-signins": "Review application {name}'s sign-ins and the changes it made from {first} "
    "to {last}: Entra logs which credential signed in, never which repository.",
}
ORDER = {
    "aws": ("narrow-trust", "revoke-sessions", "review-made"),
    "entra": ("narrow-credential", "wait-out-tokens", "review-signins"),
}


def _minted(trust: dict[str, Any], exchanges: list[Exchange]) -> list[Exchange]:
    return [
        x
        for x in exchanges
        if x.provider == trust["provider"]
        and x.target == trust["target"]
        and not x.refused
        and (x.provider == "aws" or x.credential_id == trust.get("credential_id"))
    ]


def _refused_by_narrowed(trust: dict[str, Any], subject: str | None) -> bool:
    keep = trust["narrowed"]["subjects"]
    return subject is None or not any(gh.allows(s, subject) for s in keep)


def selected(data: dict[str, Any], names: list[str], exchanges: list[Exchange]) -> list[str]:
    """The trusts to close: those named, or else every trust that fails the check or minted
    for a subject its narrowed form wouldn't allow."""
    out = []
    for t in data["trusts"]:
        if names:
            if t["name"] in names or t["target"] in names or t["id"] in names:
                out.append(t["id"])
            continue
        if t["fails"] or any(
            x.provider == "aws" and _refused_by_narrowed(t, x.subject)
            for x in _minted(t, exchanges)
        ):
            out.append(t["id"])
    if names and not out:
        raise ValueError(f"no trust named {', '.join(names)} in the map.")
    return out


def _step(n: int, trust: dict[str, Any], kind: str, fill: dict[str, str]) -> dict[str, Any]:
    return {
        "id": str(n),
        "trust": trust["id"],
        "provider": trust["provider"],
        "kind": kind,
        "how": HOW[kind].format(**{k: defanged(v, 300) for k, v in fill.items()}),
        "done_at": None,
        "reason": None,
        "reopened": None,
    }


def plan(
    data: dict[str, Any],
    exchanges: list[Exchange],
    made: list[Made],
    *,
    names: list[str] | None = None,
) -> dict[str, Any]:
    """``close.json``: per trust, the steps in the order that holds."""
    ids = selected(data, names or [], exchanges)
    steps: list[dict[str, Any]] = []
    trusts: dict[str, dict[str, Any]] = {}
    for t in data["trusts"]:
        if t["id"] not in ids:
            continue
        minted = _minted(t, exchanges)
        keys = sorted({x.session_key for x in minted if x.session_key})
        children = [m for m in made if m.parent in keys]
        first = min((x.at for x in minted), default=None)
        last = max((x.at for x in minted), default=None)
        name = t["name"]
        fill = {
            "name": name.split(" / ", 1)[0],
            "target": t["target"],
            "credential": str(t.get("credential_id") or ""),
            "first": first.isoformat() if first else "the first exchange",
            "last": last.isoformat() if last else "now",
            "made": ", ".join(f"{m.kind} {m.credential}" for m in children[:10])
            or "nothing in the logs given",
            "why": "; ".join(t["narrowed"]["todo"]) or "nothing should mint into it",
        }
        for kind in ORDER[t["provider"]]:
            if kind == "narrow-trust" and not t["narrowed"].get("condition"):
                kind = "remove-trust"
            steps.append(_step(len(steps) + 1, t, kind, fill))
        trusts[t["id"]] = {
            "name": name,
            "provider": t["provider"],
            "target": t["target"],
            "credential_id": t.get("credential_id"),
            "narrowed": t["narrowed"],
            "sessions": {x.session_key: x.at.isoformat() for x in minted if x.session_key},
            "subjects": sorted({x.subject for x in minted if x.subject}),
            "made": [
                {"kind": m.kind, "credential": defanged(m.credential), "at": m.at.isoformat()}
                for m in children
            ],
        }
    return {
        "schema": SCHEMA,
        "kind": "trust-close",
        "reflex_version": __version__,
        "trusts": trusts,
        "gaps": list(data["gaps"]),
        "steps": steps,
    }


def _open(step: dict[str, Any]) -> bool:
    return step["done_at"] is None or step["reopened"] is not None


def _chain(data: dict[str, Any], step: dict[str, Any]) -> list[dict[str, Any]]:
    return [s for s in data["steps"] if s["trust"] == step["trust"]]


def mark(folder: Path, step_id: str, reason: str, at: datetime) -> dict[str, Any]:
    """Record a step done. Refuses while an earlier step of the same trust is open: revoking
    sessions while the trust is open lets the attacker mint a new one."""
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
            f"step {first['id']} ({first['kind']}) is still open, and it undoes step {step_id} "
            "if left: do it first."
        )
    step["done_at"] = at.isoformat()
    step["reason"] = defanged(reason, 300)
    step["reopened"] = None
    _save(data, folder)
    return step


def _evidence(
    step: dict[str, Any], trust: dict[str, Any], exchanges: list[Exchange], events: list[Event]
) -> str | None:
    """What shows a done step didn't hold, or None."""
    done = datetime.fromisoformat(str(step["done_at"]))
    after = [x for x in _minted(trust, exchanges) if x.at > done]
    if step["kind"] in ("narrow-trust", "remove-trust"):
        bad = next((x for x in after if _refused_by_narrowed(trust, x.subject)), None)
        if bad is not None:
            return (
                f"{bad.subject} still minted into the role at {bad.at.isoformat()}: the trust "
                "wasn't narrowed"
            )
    elif step["kind"] == "narrow-credential" and after:
        return f"the credential signed in again at {after[0].at.isoformat()}: it wasn't deleted"
    elif step["kind"] == "revoke-sessions":
        older = {k for k, t in trust["sessions"].items() if datetime.fromisoformat(t) < done}
        older |= {x.session_key for x in _minted(trust, exchanges) if x.session_key and x.at < done}
        used = next(
            (
                e
                for e in events
                if e.credential_id in older and e.time > done and e.result == Result.SUCCESS
            ),
            None,
        )
        if used is not None:
            return (
                f"session {used.credential_id} issued before the revoke worked at "
                f"{used.time.isoformat()} ({used.action})"
            )
    return None


def status(folder: Path, exchanges: list[Exchange], events: list[Event]) -> dict[str, Any]:
    """Does every trust hold? Every step marked, nothing it closed minted or used again in the
    logs given, and each provider's logs reaching past its last mark."""
    data = read(folder)
    reopened: list[dict[str, Any]] = []
    for tid, trust in data["trusts"].items():
        broken = False
        for s in [s for s in data["steps"] if s["trust"] == tid]:
            if s["done_at"] is None:
                continue
            if broken:
                s["reopened"] = "an earlier step was reopened"
                continue
            ev = _evidence(s, trust, exchanges, events)
            s["reopened"] = defanged(ev, 300) if ev else None
            if ev:
                broken = True
                reopened.append(s)
    gaps: list[str] = []
    for prov in ("aws", "entra"):
        marks = [
            datetime.fromisoformat(str(s["done_at"]))
            for s in data["steps"]
            if s["provider"] == prov and s["done_at"] is not None
        ]
        if not marks:
            continue
        times = [x.at for x in exchanges if x.provider == prov]
        if prov == "aws":
            times += [e.time for e in events if e.source == "cloudtrail"]
        last = max(times, default=None)
        if last is None:
            gaps.append(f"no {SOURCE[prov]} after the marks: a re-mint can't be ruled out")
        elif last < max(marks):
            gaps.append(
                f"{SOURCE[prov]} ends at {last.isoformat()}, before the last mark at "
                f"{max(marks).isoformat()}: read later logs"
            )
    open_steps = [s for s in data["steps"] if _open(s)]
    held = not open_steps and not gaps
    _save(data, folder)
    result = {
        "schema": SCHEMA,
        "kind": "trust-status",
        "held": held,
        "steps": len(data["steps"]),
        "open": [s["id"] for s in open_steps],
        "reopened": [{"id": s["id"], "why": s["reopened"]} for s in reopened],
        "gaps": gaps,
    }
    body = json.dumps(result, indent=2) + "\n"
    check_no_secrets(body, STATUS_FILE)
    (folder / STATUS_FILE).write_text(body, encoding="utf-8", newline="\n")
    return result


def render_md(data: dict[str, Any]) -> str:
    lines = [
        "# Closing the trusts",
        "",
        "Take each trust's steps in order: `reflex trust mark STEP --reason ...` refuses one "
        "while an earlier one is open. Then `reflex trust status` with logs from after the last "
        "mark. Reflex takes none of these steps itself.",
        "",
    ]
    if data["gaps"]:
        lines += ["## Gaps", "", *[f"- {md_text(g, 300)}" for g in data["gaps"]], ""]
    for tid, trust in data["trusts"].items():
        lines += [f"## {md_text(trust['name'])} ({trust['provider']})", ""]
        if trust["subjects"]:
            lines.append(
                "Minted for: " + ", ".join(f"`{md_text(s)}`" for s in trust["subjects"][:8]) + "."
            )
            lines.append("")
        lines += ["| Step | Do | State |", "|---|---|---|"]
        for s in data["steps"]:
            if s["trust"] != tid:
                continue
            state = (
                f"reopened: {md_text(s['reopened'])}"
                if s["reopened"]
                else f"done {s['done_at']}"
                if s["done_at"]
                else "open"
            )
            lines.append(f"| {s['id']} | {md_own(s['how'], 700)} | {state} |")
        n = trust["narrowed"]
        fix = n.get("condition") or n.get("credentials")
        if fix:
            lines += ["", "The narrowed trust:", "", "```json", json.dumps(fix, indent=2), "```"]
        lines.append("")
    return "\n".join(lines)


def _save(data: dict[str, Any], folder: Path) -> None:
    body = json.dumps(data, indent=2) + "\n"
    md = render_md(data)
    for text, name in ((body, PLAN_FILE), (md, "close.md")):
        check_no_secrets(text, name)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / PLAN_FILE).write_text(body, encoding="utf-8", newline="\n")
    (folder / "close.md").write_text(md, encoding="utf-8", newline="\n")


def write(data: dict[str, Any], folder: Path) -> Path:
    _save(data, folder)
    return folder / "close.md"


def read(folder: Path) -> dict[str, Any]:
    data = json.loads((folder / PLAN_FILE).read_text("utf-8"))
    if not isinstance(data, dict) or data.get("kind") != "trust-close":
        raise ValueError(f"{PLAN_FILE}: not written by reflex trust close.")
    return data


__all__ = ["mark", "plan", "read", "selected", "status", "write"]

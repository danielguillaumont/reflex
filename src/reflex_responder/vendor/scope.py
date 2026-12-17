"""Scope a vendor breach (BUILD_PLAN 26.2, goal 2): from an advisory to an outbreak list.

``reflex vendor scope`` matches the advisory against the grant inventory (``vendor grants``),
the credentials the operator gave the vendor (``shared.yaml``) and what ``vendor loot`` found in
the data, and writes ``exposure.json`` in v5.0's format with a ``reach.yaml`` beside it. Then
``reflex outbreak plan``, ``declare``, ``mark`` and ``status`` run unchanged:

- a grant is a credential of kind ``entra_app_grant``, ``github_app_installation`` or
  ``salesforce_connected_app``; outbreak mode contains an Entra one with v0.4's
  ``entra.disable_service_principal``, and the others are steps for a person;
- a grant reads the records loot came from, so the plan blocks it before the keys inside are
  rotated.

Grades:
- **Confirmed:** the advisory names the grant's app ID; a shared credential when the advisory
  says the vendor's secret store was taken; a loot credential, which was in data an exposed
  grant could read.
- **Possible:** a grant matched only by publisher or name (vendors publish several apps); a
  shared credential when the advisory doesn't say the store was taken.

Files only.
"""

from __future__ import annotations

import fnmatch
import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from reflex_responder import __version__
from reflex_responder.intake import LABELS, CredentialKind
from reflex_responder.outbreak.scope import Window, exposure_id
from reflex_responder.sanitize import UnsafeFixture, check_no_secrets
from reflex_responder.text import defanged, md_text
from reflex_responder.vendor import grants as vg

SCHEMA = 1
CONFIRMED = "confirmed"
POSSIBLE = "possible"
LOOT_FILE = "loot.jsonl"
REACH_FILE = "reach.yaml"
GRANT_KINDS = {
    "entra": "entra_app_grant",
    "github": "github_app_installation",
    "salesforce": "salesforce_connected_app",
}
PLATFORM_NAMES = {"entra": "Entra app", "github": "GitHub app", "salesforce": "Salesforce app"}
# A grant that reads whole data sets, or whose reach is unknown, reads every record of its
# platform that loot came from. Unknown is never read as "reads nothing".
READS_ALL = frozenset({"admin", "read-all", "unknown"})


class Apps(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entra: list[str] = Field(default_factory=list)  # app IDs
    github: list[str] = Field(default_factory=list)  # app slugs or app IDs
    salesforce: list[str] = Field(default_factory=list)  # connected app names


class Publisher(BaseModel):
    model_config = ConfigDict(extra="forbid")

    names: list[str] = Field(default_factory=list)  # as shown; * matches
    ids: list[str] = Field(default_factory=list)  # verified publisher IDs, owner tenants, app IDs


class Iocs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    networks: list[str] = Field(default_factory=list)
    user_agents: list[str] = Field(default_factory=list)


class Advisory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    vendor: str
    window: Window
    apps: Apps = Field(default_factory=Apps)
    publisher: Publisher = Field(default_factory=Publisher)
    secrets_taken: bool = False
    iocs: Iocs = Field(default_factory=Iocs)


class Shared(BaseModel):
    """A credential the operator gave the vendor: an ID or fingerprint, never a value."""

    model_config = ConfigDict(extra="forbid")

    credential: str
    kind: str = "unknown"
    label: str = ""
    principal: str | None = None


class SharedFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    shared: list[Shared] = Field(default_factory=list)


def _match(grant: dict[str, Any], adv: Advisory) -> tuple[str, str] | None:
    """The grade and why, if the advisory covers this grant."""
    named = getattr(adv.apps, grant["platform"])
    if grant["app_id"] in named or grant["name"] in named:
        return CONFIRMED, f"the advisory names {grant['name']}"
    pub_ids = set(adv.publisher.ids)
    if grant.get("publisher_id") and grant["publisher_id"] in pub_ids:
        return POSSIBLE, f"published by {adv.vendor} (publisher {grant['publisher_id']})"
    for pattern in adv.publisher.names:
        for value in (grant.get("publisher"), grant["name"]):
            if value and fnmatch.fnmatch(value.lower(), pattern.lower()):
                return POSSIBLE, f"{value} matches {pattern}: the advisory doesn't name this app"
    return None


def read_loot(folder: Path) -> list[dict[str, Any]]:
    path = folder / LOOT_FILE
    if not path.exists():
        return []
    rows = []
    for line in path.read_text("utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            if row.get("reflex_loot") == 1 and row.get("credential"):
                rows.append(row)
    return rows


def scope(
    adv: Advisory,
    grants: dict[str, Any],
    *,
    shared: SharedFile | None,
    loot: list[dict[str, Any]] | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The exposure list and its reach file."""
    gaps = [f"grants: {g}" for g in grants.get("gaps") or []]
    if not any(grants.get("inputs", {}).values()):
        gaps.append("no platform was exported: no grant could be matched")
    if shared is None:
        gaps.append(
            f"no shared.yaml: credentials you gave {adv.vendor} (API keys in its settings) "
            "aren't listed. Treat every one as exposed until you have checked"
        )
    if loot is None:
        gaps.append(
            "no loot: the data the grants could read wasn't searched for credentials "
            "(reflex vendor loot)"
        )
    start, end = adv.window.start.isoformat(), adv.window.end.isoformat()
    rows: list[dict[str, Any]] = []
    reach: list[dict[str, Any]] = []
    matched: dict[str, list[str]] = {}
    for g in grants.get("grants") or []:
        hit = _match(g, adv)
        if hit is None:
            continue
        grade, why = hit
        key = g["id"]
        what = PLATFORM_NAMES[g["platform"]]
        rows.append(
            _row(
                key,
                GRANT_KINDS[g["platform"]],
                f"{g['name']} ({what}, {g['reach']} reach)",
                grade,
                start,
                end,
                principal=g["app_id"] if g["platform"] == "entra" else None,
                via=[_via(g["platform"], g["name"], adv, start, grade, f"{why}. {g['reach_why']}")],
                note=(
                    "it can ask for new access tokens with its refresh token until it is blocked"
                    if g.get("refresh")
                    else None
                ),
            )
        )
        if g["reach"] in READS_ALL:
            matched.setdefault(g["platform"], []).append(key)
            reach.append({"credential": key, "reads": [f"{g['platform']}:*"]})
        else:
            reach.append({"credential": key, "reads": []})
    for s in shared.shared if shared else []:
        grade = CONFIRMED if adv.secrets_taken else POSSIBLE
        why = (
            f"the advisory says {adv.vendor}'s store of customer secrets was taken"
            if adv.secrets_taken
            else f"held by {adv.vendor}; the advisory doesn't say its secret store was taken"
        )
        rows.append(
            _row(
                s.credential,
                s.kind,
                s.label or f"given to {adv.vendor}",
                grade,
                start,
                end,
                principal=s.principal,
                stored_in=[f"vendor:{adv.vendor}"],
                via=[_via("vendor", adv.vendor, adv, start, grade, why)],
            )
        )
    for item in loot or []:
        store = str(item.get("store") or "unknown:records")
        platform = store.split(":", 1)[0]
        readers = matched.get(platform, [])
        if not readers:
            gaps.append(
                f"loot from {store} isn't readable by any exposed grant: "
                "it is listed, but its order can't be worked out"
            )
        rows.append(
            _row(
                str(item["credential"]),
                str(item.get("kind") or "unknown"),
                f"{_kind_label(item.get('kind'))} found in {item.get('where') or store}",
                str(item.get("grade") or CONFIRMED),
                start,
                end,
                stored_in=[store],
                via=[
                    _via(
                        platform,
                        store,
                        adv,
                        start,
                        str(item.get("grade") or CONFIRMED),
                        f"found in {item.get('where') or store}, which "
                        + (", ".join(readers[:3]) if readers else "an exposed grant")
                        + " could read",
                    )
                ],
            )
        )
    seen: dict[str, dict[str, Any]] = {}
    for r in rows:
        have = seen.get(r["credential"])
        if have is None or (have["grade"] == POSSIBLE and r["grade"] == CONFIRMED):
            seen[r["credential"]] = r
    out = sorted(seen.values(), key=lambda r: (r["grade"] != CONFIRMED, r["kind"], r["label"]))
    for r in out:
        if r["kind"] in GRANT_KINDS.values():
            continue
        reach.append({"credential": r["credential"], "reads": []})
    exposure = {
        "schema": SCHEMA,
        "kind": "vendor-scope",
        "reflex_version": __version__,
        "ioc": {"name": defanged(adv.name), "from": start, "to": end},
        "vendor": defanged(adv.vendor),
        "inputs": {
            "grants": len(grants.get("grants") or []),
            "shared": shared is not None,
            "loot": loot is not None,
        },
        "gaps": sorted(set(gaps)),
        "notes": [],
        "affected": [],
        "iocs": {
            "networks": [defanged(n) for n in adv.iocs.networks],
            "user_agents": [defanged(u) for u in adv.iocs.user_agents],
        },
        "exposures": out,
    }
    return exposure, {"reach": reach}


def _kind_label(kind: Any) -> str:
    try:
        return LABELS[CredentialKind(str(kind))]
    except (ValueError, KeyError):
        return "a credential"


def _via(
    platform: str, name: str, adv: Advisory, start: str, grade: str, why: str
) -> dict[str, Any]:
    return {
        "repo": defanged(platform),
        "workflow": defanged(name),
        "job": "grant" if platform in GRANT_KINDS else "held",
        "run": defanged(adv.name),
        "started": start,
        "grade": grade,
        "why": defanged(why, 300),
    }


def _row(
    key: str,
    kind: str,
    label: str,
    grade: str,
    start: str,
    end: str,
    *,
    via: list[dict[str, Any]],
    principal: str | None = None,
    stored_in: list[str] | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    return {
        "id": exposure_id(key),
        "credential": defanged(key),
        "kind": kind,
        "label": defanged(label),
        "grade": grade,
        "first_exposed": start,
        "last_exposed": end,
        "secrets": [],
        "stored_in": [defanged(s) for s in stored_in or []],
        "expires": None,
        "note": note,
        "principal": defanged(principal) if principal else None,
        "via": via,
    }


# -- Reading and writing ------------------------------------------------------------------------


def _safe_yaml(path: Path, what: str) -> Any:
    text = path.read_text("utf-8")
    try:
        check_no_secrets(text, path.name)
    except UnsafeFixture:
        raise ValueError(
            f"{path.name} looks like it holds a secret value. Keep only key IDs or "
            f"fingerprints (sha256:...) in the {what}; treat that value as exposed too."
        ) from None
    return yaml.safe_load(text) or {}


def read_advisory(path: Path) -> Advisory:
    return Advisory.model_validate(_safe_yaml(path, "advisory"))


def read_shared(path: Path) -> SharedFile:
    return SharedFile.model_validate(_safe_yaml(path, "shared list"))


def render_md(data: dict[str, Any]) -> str:
    ex = data["exposures"]
    grants = [e for e in ex if e["kind"] in GRANT_KINDS.values()]
    confirmed = sum(e["grade"] == CONFIRMED for e in ex)
    lines = [
        f"# Vendor breach: {md_text(data['ioc']['name'])}",
        "",
        f"{md_text(data['vendor'])}, {data['ioc']['from']} to {data['ioc']['to']}. "
        f"{len(grants)} grant(s) and {len(ex) - len(grants)} other credential(s) exposed, "
        f"{confirmed} Confirmed and {len(ex) - confirmed} Possible.",
        "",
        "Next: `reflex outbreak plan --dir <this folder> --reach <this folder>/reach.yaml`.",
        "",
    ]
    if data["gaps"]:
        lines += ["## Gaps", "", *[f"- {md_text(g, 300)}" for g in data["gaps"]], ""]
    lines += ["## Exposed", "", "| ID | What | Kind | Grade | Why |", "|---|---|---|---|---|"]
    for e in ex:
        lines.append(
            f"| {e['id']} | {md_text(e['label'])} | {e['kind']} | {e['grade'].capitalize()} "
            f"| {md_text(e['via'][0]['why'], 300)} |"
        )
    lines.append("")
    return "\n".join(lines)


def write(data: dict[str, Any], reach: dict[str, Any], out: Path) -> tuple[Path, Path, Path]:
    out.mkdir(parents=True, exist_ok=True)
    js, md, rf = out / "exposure.json", out / "exposure.md", out / REACH_FILE
    js.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    md.write_text(render_md(data), encoding="utf-8", newline="\n")
    rf.write_text(yaml.safe_dump(reach, sort_keys=False), encoding="utf-8", newline="\n")
    return js, md, rf


def read_grants(folder: Path) -> dict[str, Any]:
    return vg.read(folder)

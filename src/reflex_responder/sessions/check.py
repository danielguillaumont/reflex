"""Is device code sign-in blocked? (BUILD_PLAN 28.2 goal 4.)

Reads Conditional Access policies exported from Graph (``identity/conditionalAccess/policies``,
as ``{"value": [...]}``) and answers three questions:

- **Device code blocked** (fails the check): an enabled policy for all users and all apps whose
  authentication flows condition names ``deviceCodeFlow`` and whose grant is ``block``. A policy
  in report-only mode doesn't count. Excluded users, groups and roles are listed: they can
  still be phished this way.
- **Security info registration protected** and **device registration protected** (warnings):
  an enabled policy on the user action ``urn:user:registersecurityinfo`` or
  ``urn:user:registerdevice`` with a grant control.

It never edits a policy: it prints the JSON that would fix it, for a person to create (in
report-only first). TODO(verify): every field name below against the Graph
conditionalAccessPolicy resource, especially ``authenticationFlows.transferMethods`` (a
comma-separated flags string) and the user action URNs.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from reflex_responder.text import defanged

ENABLED = "enabled"
DEVICE_CODE = "deviceCodeFlow"
REGISTER_INFO = "urn:user:registersecurityinfo"
REGISTER_DEVICE = "urn:user:registerdevice"

FIX = {
    "displayName": "Block device code flow",
    "state": "enabledForReportingButNotEnforced",
    "conditions": {
        "users": {"includeUsers": ["All"], "excludeUsers": ["<break-glass account IDs>"]},
        "applications": {"includeApplications": ["All"]},
        "authenticationFlows": {"transferMethods": DEVICE_CODE},
    },
    "grantControls": {"operator": "OR", "builtInControls": ["block"]},
}


def _obj(v: object) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _list(v: object) -> list[str]:
    return [str(x) for x in v] if isinstance(v, list) else []


@dataclass
class Result:
    policies: int
    blocked_by: list[str] = field(default_factory=list)
    report_only: list[str] = field(default_factory=list)
    excluded: list[str] = field(default_factory=list)
    info_protected: list[str] = field(default_factory=list)
    device_protected: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return bool(self.blocked_by)

    def lines(self) -> list[str]:
        out = []
        if self.blocked_by:
            out.append(f"OK device code sign-in is blocked by: {', '.join(self.blocked_by)}")
            if self.excluded:
                out.append(
                    "WARN still allowed for the excluded "
                    + ", ".join(self.excluded[:10])
                    + (" and more" if len(self.excluded) > 10 else "")
                    + ": each can still be phished with a device code"
                )
        else:
            out.append("FAIL no enabled policy blocks device code sign-in for all users")
            for name in self.report_only:
                out.append(f"FAIL {name} would block it, but is in report-only mode")
        if not self.info_protected:
            out.append(
                "WARN no enabled policy protects security info registration "
                f"({REGISTER_INFO}): an attacker with a session can add its own MFA method"
            )
        if not self.device_protected:
            out.append(
                f"WARN no enabled policy protects device registration ({REGISTER_DEVICE}): a "
                "phished session can register a device whose token survives a password reset"
            )
        return out


def _blocks_device_code(p: dict[str, Any]) -> bool:
    cond = _obj(p.get("conditions"))
    flows = _obj(cond.get("authenticationFlows")).get("transferMethods")
    methods = {m.strip() for m in str(flows or "").split(",")} | set(_list(flows))
    users = _obj(cond.get("users"))
    apps = _obj(cond.get("applications"))
    return (
        DEVICE_CODE in methods
        and "block" in _list(_obj(p.get("grantControls")).get("builtInControls"))
        and "All" in _list(users.get("includeUsers"))
        and "All" in _list(apps.get("includeApplications"))
    )


def _protects(p: dict[str, Any], action: str) -> bool:
    apps = _obj(_obj(p.get("conditions")).get("applications"))
    grant = _obj(p.get("grantControls"))
    has_grant = bool(_list(grant.get("builtInControls"))) or bool(
        grant.get("authenticationStrength")
    )
    return action in _list(apps.get("includeUserActions")) and has_grant


def check(policies: list[dict[str, Any]]) -> Result:
    out = Result(policies=len(policies))
    for p in policies:
        name = defanged(p.get("displayName") or p.get("id") or "a policy")
        state = str(p.get("state") or "")
        if _blocks_device_code(p):
            if state == ENABLED:
                out.blocked_by.append(name)
                users = _obj(_obj(p.get("conditions")).get("users"))
                for key, label in (
                    ("excludeUsers", "user"),
                    ("excludeGroups", "group"),
                    ("excludeRoles", "role"),
                ):
                    out.excluded += [f"{label} {defanged(x)}" for x in _list(users.get(key))]
            else:
                out.report_only.append(name)
        if state == ENABLED and _protects(p, REGISTER_INFO):
            out.info_protected.append(name)
        if state == ENABLED and _protects(p, REGISTER_DEVICE):
            out.device_protected.append(name)
    return out


def read(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text("utf-8"))
    rows = data.get("value") if isinstance(data, dict) else data
    if not isinstance(rows, list):
        raise ValueError(f"{path.name}: not a Conditional Access export (see docs/sessions.md).")
    return [r for r in rows if isinstance(r, dict)]


def fix_json() -> str:
    return json.dumps(FIX, indent=2)


__all__ = ["FIX", "Result", "check", "fix_json", "read"]

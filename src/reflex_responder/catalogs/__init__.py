"""Reviewed data catalogs (YAML), loaded once."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from typing import Any

import yaml


@dataclass(frozen=True)
class CatalogAction:
    action: str
    tier0: bool
    why: str


@cache
def aws_actions() -> tuple[CatalogAction, ...]:
    raw = yaml.safe_load(files(__package__).joinpath("aws_tier0.yaml").read_text("utf-8"))
    return tuple(CatalogAction(a["action"], bool(a["tier0"]), a["why"]) for a in raw["actions"])


@dataclass(frozen=True)
class CatalogEntry:
    name: str
    tier0: bool
    why: str
    subscription_or_higher: bool = False


@dataclass(frozen=True)
class EntraCatalog:
    app_roles: dict[str, CatalogEntry]
    directory_roles: dict[str, CatalogEntry]
    azure_roles: dict[str, CatalogEntry]
    children_audit: dict[str, str]
    children_azure: dict[str, str]


def _entries(raw: list[dict[str, Any]]) -> dict[str, CatalogEntry]:
    return {
        e["name"].lower(): CatalogEntry(
            e["name"], bool(e["tier0"]), e["why"], bool(e.get("subscription_or_higher", False))
        )
        for e in raw
    }


@cache
def entra() -> EntraCatalog:
    raw = yaml.safe_load(files(__package__).joinpath("entra.yaml").read_text("utf-8"))
    return EntraCatalog(
        app_roles=_entries(raw["app_roles"]),
        directory_roles=_entries(raw["directory_roles"]),
        azure_roles=_entries(raw["azure_roles"]),
        children_audit={k.lower(): v for k, v in raw["children_audit"].items()},
        children_azure={k.lower(): v for k, v in raw["children_azure"].items()},
    )


@dataclass(frozen=True)
class GitHubCatalog:
    scopes: dict[str, CatalogEntry]
    fine_grained: dict[str, CatalogEntry]
    children: dict[str, str]


@cache
def github() -> GitHubCatalog:
    raw = yaml.safe_load(files(__package__).joinpath("github.yaml").read_text("utf-8"))
    return GitHubCatalog(
        scopes=_entries(raw["scopes"]),
        fine_grained=_entries(raw["fine_grained"]),
        children={k.lower(): v for k, v in raw["children"].items()},
    )


@dataclass(frozen=True)
class ContainmentAction:
    """A move v0.4 could make (BUILD_PLAN 18.4). v0.3 only names these in decisions."""

    id: str
    provider: str  # aws, entra or github
    tier: int  # 1: reversible, may be automatic; 2: irreversible, a human decides
    call: str  # TODO(verify): every call, before v0.4 makes it
    undo: str
    permission: str
    breaks: str
    applies_to: tuple[str, ...]
    verified: bool
    human: str | None = None  # Tier 2: the command a human runs, with {credential} and {principal}

    def command(self, credential: str, principal: str | None) -> str | None:
        if self.human is None:
            return None
        return self.human.replace("{credential}", credential).replace(
            "{principal}", principal or "<principal>"
        )


@cache
def containment_actions() -> dict[str, ContainmentAction]:
    raw = yaml.safe_load(files(__package__).joinpath("actions.yaml").read_text("utf-8"))
    out = {}
    for a in raw["actions"]:
        action = ContainmentAction(
            id=a["id"],
            provider=a["provider"],
            tier=int(a["tier"]),
            call=a["call"],
            undo=a["undo"],
            permission=a["permission"],
            breaks=a["breaks"],
            applies_to=tuple(a["applies_to"]),
            verified=bool(a["verified"]),
            human=a.get("human"),
        )
        out[action.id] = action
    return out

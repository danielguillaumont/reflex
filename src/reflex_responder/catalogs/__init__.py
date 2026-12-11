"""Reviewed data catalogs (YAML), loaded once."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from importlib.resources import files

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

"""GitHub Actions OIDC subjects, and how much of GitHub a pattern of them accepts.

Subjects, as GitHub documents them (docs/landscape-v9.md):

- ``repo:ORG/REPO:ref:refs/heads/BRANCH``, ``…:ref:refs/tags/TAG``,
  ``…:environment:NAME`` and ``…:pull_request``;
- the immutable form, ``repo:ORG@OWNER-ID/REPO@REPO-ID:…`` (default for repositories created,
  renamed or transferred after 2026-07-15);
- a customised subject (``include_claim_keys``), which Reflex can't parse: Unknown.

A pattern is matched the way IAM's ``StringLike`` matches: ``*`` is any run of characters, ``?``
is one, and nothing else is special.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

ISSUER_HOST = "token.actions.githubusercontent.com"
ISSUER = f"https://{ISSUER_HOST}"
KEY = ISSUER_HOST + ":"

# How much of GitHub a trust accepts, widest first.
ANY = "any"
OWNER = "owner"
REPO = "repo"
EXACT = "exact"
UNKNOWN = "unknown"
REACHES = (ANY, OWNER, REPO, UNKNOWN, EXACT)


def glob(pattern: str) -> re.Pattern[str]:
    """IAM ``StringLike``: ``*`` any run, ``?`` one character, everything else literal."""
    out = []
    for ch in pattern:
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
    return re.compile("".join(out), re.DOTALL)


def wild(text: str) -> bool:
    return "*" in text or "?" in text


@dataclass(frozen=True)
class Parts:
    """A subject or a pattern of them, split. ``owner`` and ``repo`` keep any ``@ID``."""

    owner: str
    repo: str
    rest: str

    @property
    def owner_name(self) -> str:
        return self.owner.split("@", 1)[0]

    @property
    def repo_name(self) -> str:
        return self.repo.split("@", 1)[0]

    @property
    def owner_id(self) -> str | None:
        return self.owner.split("@", 1)[1] if "@" in self.owner else None

    @property
    def repo_id(self) -> str | None:
        return self.repo.split("@", 1)[1] if "@" in self.repo else None

    @property
    def full_name(self) -> str:
        return f"{self.owner_name}/{self.repo_name}"


def parts(subject: str) -> Parts | None:
    """``repo:OWNER/REPO:REST`` split, or None for anything else (a customised subject)."""
    if not subject.startswith("repo:") or "/" not in subject:
        return None
    owner, _, tail = subject[len("repo:") :].partition("/")
    repo, _, rest = tail.partition(":")
    if not owner or not repo:
        return None
    return Parts(owner, repo, rest)


def reach(pattern: str | None) -> str:
    """How much of GitHub one ``sub`` pattern accepts. None: no ``sub`` condition at all."""
    if pattern is None or pattern.strip("*?") == "":
        return ANY
    p = parts(pattern)
    if p is None:
        return ANY if pattern.startswith(("*", "?", "repo:*", "repo:?")) else UNKNOWN
    if wild(p.owner):
        return ANY
    if wild(p.repo):
        return OWNER
    if wild(p.rest) or not p.rest:
        return REPO
    return EXACT


def widest(reaches: list[str]) -> str:
    return min(reaches, key=REACHES.index) if reaches else EXACT


def _concrete(text: str) -> str:
    return text.replace("*", "x").replace("?", "x")


def accepts_pull_requests(pattern: str | None) -> bool:
    """Whether a pull request run's subject (``repo:O/R:pull_request``) matches."""
    if reach(pattern) == ANY:
        return True
    p = parts(pattern or "")
    if p is None:
        return False
    probe = f"repo:{_concrete(p.owner)}/{_concrete(p.repo)}:pull_request"
    return bool(glob(pattern or "").fullmatch(probe))


def allows(pattern: str, subject: str) -> bool:
    return bool(glob(pattern).fullmatch(subject))


def is_pull_request(subject: str) -> bool:
    p = parts(subject)
    return p is not None and p.rest == "pull_request"


__all__ = [
    "ANY",
    "EXACT",
    "ISSUER",
    "ISSUER_HOST",
    "KEY",
    "OWNER",
    "REACHES",
    "REPO",
    "UNKNOWN",
    "Parts",
    "accepts_pull_requests",
    "allows",
    "glob",
    "is_pull_request",
    "parts",
    "reach",
    "widest",
    "wild",
]

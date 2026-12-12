"""GitHub provider: personal access tokens (BUILD_PLAN section 7.4).

Identify and Trace come from the organization audit log searched by ``hashed_token``
(base64 of the token's SHA-256), which never needs the token itself. An opt-in probe
(``--probe``) calls ``GET /user`` with the leaked token to learn its owner, scopes and expiry.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from reflex_responder.catalogs import github as catalog
from reflex_responder.intake import CredentialKind, CredentialRef
from reflex_responder.models import (
    Child,
    Event,
    Grade,
    Grant,
    Identity,
    Result,
    SourceCoverage,
)
from reflex_responder.providers.base import Ctx
from reflex_responder.sources.base import CallError
from reflex_responder.sources.http import HttpSource

API = "https://api.github.com"
# Web and API events are kept 180 days, Git events 7 (checked 2026-12-11):
# https://docs.github.com/en/enterprise-cloud@latest/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/reviewing-the-audit-log-for-your-organization
AUDIT_RETENTION_DAYS = 180
# Header name from https://github.blog/changelog/2021-07-26-expiration-options-for-personal-access-tokens/
# TODO(verify): the value format isn't documented; parse_expiry accepts "UTC" or an offset.
EXPIRY_HEADER = "github-authentication-token-expiration"
_NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')
CHILD_ID_FIELDS = (
    "key",
    "fingerprint",
    "hook_id",
    "user",
    "invitee",
    "name",
    "integration",
    "repo",
)
WRITE_LEVELS = {"write", "admin"}


def from_ms(value: Any) -> datetime:
    return datetime.fromtimestamp(int(value) / 1000, tz=UTC)


def parse_expiry(value: str) -> datetime | None:
    """GitHub sends e.g. '2027-01-01 00:00:00 UTC' or '2027-01-01 00:00:00 -0800'."""
    for fmt in ("%Y-%m-%d %H:%M:%S %Z", "%Y-%m-%d %H:%M:%S %z"):
        try:
            t = datetime.strptime(value, fmt)
        except ValueError:
            continue
        return t if t.tzinfo else t.replace(tzinfo=UTC)
    return None


def audit_event(e: dict[str, Any], credential_id: str | None) -> Event:
    """An org audit-log event as an Event. `@timestamp` is UTC epoch milliseconds."""
    return Event(
        time=from_ms(e["@timestamp"]),
        source="github:audit-log",
        action=f"github:{e.get('action', 'unknown')}",
        target=e.get("repo") or e.get("name") or e.get("user"),
        result=Result.SUCCESS,
        ip=e.get("actor_ip"),  # TODO(verify): field name; absent unless IP disclosure is on
        user_agent=e.get("user_agent"),
        credential_id=credential_id,
        principal=e.get("actor"),
        raw_ref=f"audit:{e.get('_document_id') or e.get('@timestamp')}",
    )


def audit_phrase(hashed_token: str, since: datetime) -> str:
    return f'hashed_token:"{hashed_token}" created:>={since.strftime("%Y-%m-%d")}'


class GitHubProvider:
    name = "github"

    def __init__(self, org_src: HttpSource, org: str, probe_src: HttpSource | None = None) -> None:
        self.src = org_src
        self.org = org
        self.probe = probe_src
        self.audit: list[dict[str, Any]] = []
        self.audit_error: str | None = None
        self.user: dict[str, Any] = {}
        self.headers: dict[str, str] = {}
        self.probe_status: int | None = None
        self.token_id: str | None = None
        self.grant_ids: list[str] = []

    def matches(self, ref: CredentialRef) -> bool:
        return ref.kind in {
            CredentialKind.GITHUB_CLASSIC_PAT,
            CredentialKind.GITHUB_FINE_GRAINED_PAT,
        }

    def _pages(self, src: HttpSource, url: str, params: dict[str, Any] | None) -> Iterator[Any]:
        resp = src.get(url, params)
        while True:
            yield from resp.body or []
            m = _NEXT.search(resp.headers.get("link", ""))
            if not m:
                return
            resp = src.get(m.group(1))

    # -- Identify -----------------------------------------------------------------------

    def identify(self, ref: CredentialRef, ctx: Ctx) -> Identity | None:
        if ref.hashed_token is None:
            ctx.notes.append("No hashed token, so the audit log can't be searched.")
            return None
        self._search_audit(ref.hashed_token, ctx)
        if self.probe is not None:
            self._run_probe(ctx)
        login = self.user.get("login") or next(
            (str(e["actor"]) for e in self.audit if e.get("actor")), None
        )
        if login is None:
            ctx.notes.append(
                "Neither the audit log nor a probe named the token's owner. Run with --probe "
                "to ask GitHub directly (it sends the token to api.github.com only)."
            )
            return None
        ids = {str(e["token_id"]) for e in self.audit if e.get("token_id")}
        self.token_id = ids.pop() if len(ids) == 1 else None
        expires = (
            parse_expiry(self.headers[EXPIRY_HEADER]) if EXPIRY_HEADER in self.headers else None
        )
        if self.probe_status == 200:
            status = "active"
        elif self.probe_status == 401:
            status = "inactive"
            ctx.notes.append("GitHub rejected the token (401): revoked or expired.")
        else:
            status = "unknown"
        return Identity(
            provider="github",
            account=self.org,
            principal_id=str(self.user.get("id") or login),
            principal_name=str(login),
            principal_type="GitHub user",
            status=status,
            credential_id=self.token_id or ref.fingerprint,
            credential_expires_at=expires,
            last_used_at=max((from_ms(e["@timestamp"]) for e in self.audit), default=None),
        )

    def _search_audit(self, hashed: str, ctx: Ctx) -> None:
        params = {
            "phrase": audit_phrase(hashed, ctx.window_start),
            "include": "all",
            "per_page": "100",
        }
        try:
            self.audit = list(self._pages(self.src, f"{API}/orgs/{self.org}/audit-log", params))
        except CallError as exc:
            self.audit_error = exc.code
            ctx.notes.append(
                f"The audit log couldn't be searched ({exc.code}). It needs GitHub Enterprise "
                "Cloud and an org owner token with read:audit_log. Trace is unknown."
            )

    def _run_probe(self, ctx: Ctx) -> None:
        assert self.probe is not None  # noqa: S101 - checked by the caller
        try:
            resp = self.probe.get(f"{API}/user")
        except CallError as exc:
            self.probe_status = 401 if exc.code in {"HTTP401", "Bad credentials"} else None
            return
        self.probe_status = resp.status
        self.user = dict(resp.body or {})
        self.headers = resp.headers

    # -- Reach --------------------------------------------------------------------------

    def reach(self, ident: Identity, ctx: Ctx) -> list[Grant]:
        cat = catalog()
        grants: list[Grant] = []
        # X-OAuth-Scopes is documented for classic and OAuth tokens. TODO(verify): fine-grained
        # tokens are expected to omit it, so an absent header proves nothing.
        scopes = self.headers.get("x-oauth-scopes")
        if scopes is not None:
            for scope in [s.strip() for s in scopes.split(",") if s.strip()]:
                entry = cat.scopes.get(scope.lower())
                grants.append(
                    Grant(
                        permission=scope,
                        via="classic token scope",
                        grade=Grade.CONFIRMED,
                        tier0=bool(entry and entry.tier0),
                        note=entry.why if entry else None,
                    )
                )
        grants += self._org_role(ident.principal_name, ctx)
        grants += self._fine_grained(ident.principal_name, ctx)
        if scopes is None and not any(g.via.startswith("fine-grained") for g in grants):
            ctx.notes.append(
                "The token's own permissions are unknown: run with --probe for a classic "
                "token's scopes; fine-grained tokens are read from the org's token list."
            )
        return grants

    def _org_role(self, login: str, ctx: Ctx) -> list[Grant]:
        try:
            m = self.src.get(f"{API}/orgs/{self.org}/memberships/{login}").body or {}
        except CallError as exc:
            ctx.notes.append(f"Couldn't read {login}'s role in {self.org} ({exc.code}).")
            return []
        role = str(m.get("role", "unknown"))
        return [
            Grant(
                permission=f"org role: {role}",
                scope=self.org,
                via="owner's org membership (the token can't exceed it)",
                grade=Grade.CONFIRMED,
                tier0=role == "admin",
                note="org owner" if role == "admin" else None,
            )
        ]

    def _fine_grained(self, login: str, ctx: Ctx) -> list[Grant]:
        try:
            tokens = list(
                self._pages(
                    self.src,
                    f"{API}/orgs/{self.org}/personal-access-tokens",
                    {"per_page": "100"},
                )
            )
        except CallError as exc:
            ctx.notes.append(
                f"Fine-grained tokens weren't listed ({exc.code}); GitHub only answers this "
                "for a GitHub App installed on the org."
            )
            return []
        # The `owner` filter's query encoding isn't documented, so filter here instead.
        tokens = [t for t in tokens if (t.get("owner") or {}).get("login") == login]
        if not tokens:
            return []
        # `token_id` "can also be found in audit log events"; `id` is the grant (pat_id).
        # https://docs.github.com/en/rest/orgs/personal-access-tokens
        exact = [t for t in tokens if self.token_id and str(t.get("token_id")) == self.token_id]
        self.grant_ids = [str(t["id"]) for t in exact if t.get("id") is not None]
        grade = Grade.CONFIRMED if exact else Grade.POSSIBLE
        if not exact and len(tokens) > 1:
            ctx.notes.append(
                f"{login} has {len(tokens)} fine-grained tokens with access to {self.org}; "
                "Reflex can't tell which one leaked, so all are listed as Possible."
            )
        cat = catalog()
        grants = []
        for tok in exact or tokens:
            repos = self._token_repos(tok)
            perms = {
                **(tok.get("permissions") or {}).get("organization", {}),
                **(tok.get("permissions") or {}).get("repository", {}),
            }
            for name, level in sorted(perms.items()):
                entry = cat.fine_grained.get(name.lower())
                grants.append(
                    Grant(
                        permission=f"{name}: {level}",
                        scope=repos,
                        via=f"fine-grained token {tok.get('token_name', tok.get('id'))}",
                        grade=grade,
                        tier0=bool(entry and entry.tier0 and str(level) in WRITE_LEVELS),
                        note=entry.why if entry else None,
                    )
                )
        return grants

    def _token_repos(self, tok: dict[str, Any]) -> str:
        if tok.get("repository_selection") == "all":
            return f"all repositories in {self.org}"
        try:
            repos = list(
                self._pages(
                    self.src,
                    f"{API}/orgs/{self.org}/personal-access-tokens/{tok['id']}/repositories",
                    {"per_page": "100"},
                )
            )
        except CallError:
            return "selected repositories (unknown)"
        names = [str(r.get("full_name") or r.get("name")) for r in repos]
        more = f" and {len(names) - 5} more" if len(names) > 5 else ""
        return ", ".join(names[:5]) + more

    # -- Trace --------------------------------------------------------------------------

    def trace(self, ref: CredentialRef, ident: Identity, ctx: Ctx) -> list[Event]:
        if self.audit_error:
            ctx.coverage.append(
                SourceCoverage(
                    source="github:audit-log",
                    available=False,
                    reason=f"{self.audit_error}: needs GitHub Enterprise Cloud and an org owner.",
                )
            )
            return []
        events = [self._event(e, ident) for e in self.audit]
        ctx.coverage.append(
            SourceCoverage(
                source="github:audit-log (hashed_token)",
                available=True,
                retention_days=AUDIT_RETENTION_DAYS,
                window_start=max(ctx.window_start, ctx.now - timedelta(days=AUDIT_RETENTION_DAYS)),
                window_end=ctx.now,
                newest_event=max((e.time for e in events), default=None),
            )
        )
        ctx.coverage.append(
            SourceCoverage(
                source="github:git events (clone, fetch, push)",
                available=False,
                reason="Audit log search doesn't return Git events; they need an audit log "
                "stream or export.",
            )
        )
        return events

    def _event(self, e: dict[str, Any], ident: Identity) -> Event:
        return audit_event(e, ident.credential_id)

    # -- Children -------------------------------------------------------------------------

    def children(self, ident: Identity, events: list[Event], ctx: Ctx) -> list[Child]:
        kinds = catalog().children
        out: dict[tuple[str, str], Child] = {}
        for e in self.audit:
            action = str(e.get("action", ""))
            kind = kinds.get(action.lower())
            if not kind:
                continue
            if action == "public_key.create" and e.get("repo"):
                kind = "deploy_key"  # the same action covers account SSH keys and deploy keys
            cid = next((str(e[f]) for f in CHILD_ID_FIELDS if e.get(f)), action)
            out.setdefault(
                (kind, cid),
                Child(
                    kind=kind,
                    id=cid,
                    created_at=from_ms(e["@timestamp"]),
                    created_by=f"github:{action}",
                    detail=e.get("repo"),
                ),
            )
        return list(out.values())

    # -- Next moves -------------------------------------------------------------------------

    def next_moves(self, ident: Identity, children: list[Child], ctx: Ctx) -> list[str]:
        moves = [f"# Run as an owner of {self.org}."]
        for grant in self.grant_ids:
            # TODO(verify): pat_ids takes the grant `id` (the docs name it pat_id) and not the
            # token_id. Only a GitHub App installed on the org may call this endpoint.
            moves += [
                "# Revoke the fine-grained token's access to the org (GitHub App token):",
                f"gh api -X POST /orgs/{self.org}/personal-access-tokens "
                f"-f action=revoke -F 'pat_ids[]={grant}'",
            ]
        moves += [
            "# Revoke the token itself with GitHub's credential revocation API. It must be",
            "# called WITHOUT authentication (an authenticated call gets 403), up to 60 an hour,",
            "# and doesn't accept ghs_ installation tokens. Pipe the token in from a file:",
            "#   jq -Rn '{credentials: [input]}' < leaked-token.txt | curl -s -X POST "
            "-H 'Accept: application/vnd.github+json' "
            "https://api.github.com/credentials/revoke --data-binary @-",
            f"# Ask {ident.principal_name} to rotate anything the token could read.",
        ]
        for c in children:
            where = f" in {c.detail}" if c.detail else ""
            moves.append(f"# Review and remove {c.kind} {c.id}{where}, created with this token.")
        return moves

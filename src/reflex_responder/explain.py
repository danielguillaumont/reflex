"""Run one explanation: identify, reach, trace, children, then findings."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from reflex_responder import __version__
from reflex_responder.findings import evaluate
from reflex_responder.intake import CredentialKind, CredentialRef, Secret, build_ref
from reflex_responder.ledger import Ledger
from reflex_responder.models import Case, CredentialSummary
from reflex_responder.providers.aws import AwsProvider
from reflex_responder.providers.base import Ctx, Provider
from reflex_responder.providers.entra import EntraProvider
from reflex_responder.providers.github import GitHubProvider
from reflex_responder.sources.aws import RESPONDER_ROLE, AwsSource
from reflex_responder.sources.base import ResponseStore
from reflex_responder.sources.http import HttpSource
from reflex_responder.timeline import process

META_FILE = "meta.json"
AZURE_SCOPES = {
    "graph.microsoft.com": "https://graph.microsoft.com/.default",
    "management.azure.com": "https://management.azure.com/.default",
    "api.loganalytics.io": "https://api.loganalytics.io/.default",
    "api.loganalytics.azure.com": "https://api.loganalytics.io/.default",
}


class NotBuilt(RuntimeError):
    """The credential kind is in scope but its provider isn't built yet."""


@dataclass
class Settings:
    """Responder settings: how Reflex reaches each provider. Never the leaked credential."""

    aws_profile: str | None = None
    aws_role_name: str = RESPONDER_ROLE
    entra_tenant: str | None = None
    workspace_id: str | None = None
    github_org: str | None = None
    probe: bool = False


def github_token() -> str:
    """Reflex's own GitHub token (an org owner's, with read:audit_log and read:org)."""
    import os

    for var in ("REFLEX_GITHUB_TOKEN", "GITHUB_TOKEN"):
        if os.environ.get(var):
            return os.environ[var]
    raise RuntimeError("Set REFLEX_GITHUB_TOKEN to an org owner token for Reflex itself.")


def azure_tokens(tenant: str | None) -> Callable[[str], str]:
    """Bearer tokens for Reflex's own Entra identity (az login, managed identity, or env)."""
    from azure.identity import DefaultAzureCredential

    cred = DefaultAzureCredential(additionally_allowed_tenants=[tenant] if tenant else [])
    cache: dict[str, Any] = {}

    def token(host: str) -> str:
        scope = AZURE_SCOPES[host]
        tok = cache.get(scope)
        if tok is None or tok.expires_on - 60 < time.time():
            tok = cache[scope] = cred.get_token(scope, tenant_id=tenant)
        return str(tok.token)

    return token


def build_provider(
    ref: CredentialRef,
    settings: Settings,
    *,
    case_id: str,
    ledger: Ledger | None,
    replay: ResponseStore | None = None,
    record: ResponseStore | None = None,
    secret: Secret | None = None,
) -> Provider:
    if ref.kind is CredentialKind.AWS_ACCESS_KEY:
        return AwsProvider(
            AwsSource(
                case_id=case_id,
                ledger=ledger,
                replay=replay,
                record=record,
                profile=settings.aws_profile,
                role_name=settings.aws_role_name,
            )
        )
    if ref.kind is CredentialKind.ENTRA_CLIENT_SECRET:
        src = HttpSource(
            "entra",
            case_id,
            ledger=ledger,
            replay=replay,
            record=record,
            account=settings.entra_tenant,
            token=None if replay is not None else azure_tokens(settings.entra_tenant),
        )
        return EntraProvider(src, workspace_id=settings.workspace_id)
    if ref.kind in {CredentialKind.GITHUB_CLASSIC_PAT, CredentialKind.GITHUB_FINE_GRAINED_PAT}:
        if not settings.github_org:
            raise ValueError("GitHub tokens need --github-org.")
        live = replay is None
        org_token: Callable[[str], str] | None = None
        if live:
            responder = github_token()

            def org_token(_host: str) -> str:
                return responder

        org_src = HttpSource(
            "github",
            case_id,
            ledger=ledger,
            replay=replay,
            record=record,
            account=settings.github_org,
            token=org_token,
        )
        probe_src = None
        if settings.probe:
            if live and secret is None:
                raise ValueError("--probe needs the token itself (from --stdin or --from-file).")
            probe_token: Callable[[str], str] | None = None
            if live and secret is not None:
                leaked = secret

                def probe_token(_host: str) -> str:
                    return leaked.reveal()

            probe_src = HttpSource(
                "github-probe",
                case_id,
                ledger=ledger,
                replay=replay,
                record=record,
                account=settings.github_org,
                token=probe_token,
            )
        return GitHubProvider(org_src, settings.github_org, probe_src)
    raise NotBuilt(f"{ref.label} isn't supported in v0.1.")


def run_explain(
    ref: CredentialRef, provider: Provider, ctx: Ctx, *, mode: str, synthetic: bool = False
) -> Case:
    ident = provider.identify(ref, ctx)
    grants, events, children, moves = [], [], [], []
    if ident is not None:
        grants = provider.reach(ident, ctx)
        events = process(provider.trace(ref, ident, ctx), ctx)
        children = provider.children(ident, events, ctx)
        moves = provider.next_moves(ident, children, ctx)
    case = Case(
        case_id=ctx.case_id,
        created_at=ctx.now,
        reflex_version=__version__,
        mode="replay" if mode == "replay" else "live",
        synthetic=synthetic,
        credential=CredentialSummary.from_ref(ref),
        window_start=ctx.window_start,
        window_end=ctx.window_end,
        leaked_at=ctx.leaked_at,
        identity=ident,
        grants=grants,
        events=sorted(events, key=lambda e: e.time),
        children=children,
        coverage=ctx.coverage,
        next_moves=moves,
        notes=ctx.notes,
    )
    case.findings = evaluate(case)
    return case


def parse_since(value: str) -> timedelta:
    """'90d', '12h' or '30m'."""
    units = {"d": "days", "h": "hours", "m": "minutes"}
    if len(value) < 2 or value[-1] not in units or not value[:-1].isdigit():
        raise ValueError("Use a number and a unit, such as 90d, 12h or 30m.")
    return timedelta(**{units[value[-1]]: int(value[:-1])})


def make_ctx(
    case_id: str, *, now: datetime | None, since: timedelta, leaked_at: datetime | None
) -> Ctx:
    now = now or datetime.now(UTC)
    return Ctx(
        case_id=case_id,
        now=now,
        window_start=now - since,
        window_end=now,
        leaked_at=leaked_at,
    )


@dataclass
class Fixture:
    """A recorded run: meta.json (what was asked) plus responses.json (what came back)."""

    folder: Path
    meta: dict[str, Any]
    store: ResponseStore

    @classmethod
    def load(cls, folder: Path) -> Fixture:
        meta = json.loads((folder / META_FILE).read_text(encoding="utf-8"))
        return cls(folder, meta, ResponseStore.load(folder))

    def ref(self) -> CredentialRef:
        cred = self.meta["credential"]
        kind = CredentialKind(cred["kind"])
        if cred.get("key_id"):
            return build_ref(kind, cred["key_id"])
        # Fixtures for secret-based kinds carry only derived values, never a secret.
        return CredentialRef(
            kind=kind,
            fingerprint=cred["fingerprint"],
            display=cred["display"],
            hint=cred.get("hint"),
            hashed_token=cred.get("hashed_token"),
            app_id=cred.get("app_id"),
        )

    def ctx(self) -> Ctx:
        m = self.meta
        leaked = datetime.fromisoformat(m["leaked_at"]) if m.get("leaked_at") else None
        return make_ctx(
            m["case_id"],
            now=datetime.fromisoformat(m["now"]),
            since=parse_since(m.get("since", "90d")),
            leaked_at=leaked,
        )

    def settings(self) -> Settings:
        m = self.meta
        return Settings(
            entra_tenant=m.get("tenant"),
            workspace_id=m.get("workspace_id"),
            github_org=m.get("github_org"),
            probe=bool(m.get("probe", False)),
        )

    @property
    def synthetic(self) -> bool:
        return bool(self.meta.get("synthetic", True))


def open_ledger(out: Path, case_id: str) -> Ledger:
    return Ledger(out / case_id / "ledger.jsonl")

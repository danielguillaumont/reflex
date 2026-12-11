"""The Burst, synthetic GitHub edition (BUILD_PLAN section 11.3).

A classic PAT owned by ``dana-dev`` leaks at 10:02. Before the leak, CI uses it from its usual
network. After the leak, an agent downloads a repository, adds a webhook to a dead address and
adds a deploy key (the children). Reflex's own probe also shows up in the audit log, tagged
with Reflex's user agent, and must stay out of the suspect timeline.

Labelled **synthetic**: the audit-log API needs GitHub Enterprise Cloud, so this is built from
documented response shapes, not recorded from a real org. Event names marked TODO(verify) in
the catalog are assumed here.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from reflex_responder import __version__
from reflex_responder.gate import GROUND_TRUTH_FILE
from reflex_responder.intake import CredentialKind, build_ref
from reflex_responder.providers.github import API, EXPIRY_HEADER, audit_phrase
from reflex_responder.sources.base import Recorded, ResponseStore
from reflex_responder.sources.http import recorded
from tests import fakes

ORG = "reflex-lab"
LOGIN = "dana-dev"
TOKEN = fakes.github_classic(seed=11)
REF = build_ref(CredentialKind.GITHUB_CLASSIC_PAT, TOKEN)
TOKEN_ID = "987654"
CI_IP, CI_UA = "198.51.100.40", "octokit-rest.js/21.0.0 ci/github-actions"
AGENT_IP, AGENT_UA = "203.0.113.99", "python-httpx/0.28.1 agent/autopilot"
NOW = datetime(2026, 12, 11, 10, 40, tzinfo=UTC)
LEAK = datetime(2026, 12, 11, 10, 2, tzinfo=UTC)
WINDOW_START = NOW - timedelta(days=90)
CASE_ID = "RFX-20261211-0b0b"
HOOK_ID = "77"
DEPLOY_KEY = "SHA256:fakeDeployKeyFingerprint0000000000000000000"

META: dict[str, Any] = {
    "case_id": CASE_ID,
    "now": NOW.isoformat(),
    "leaked_at": LEAK.isoformat(),
    "since": "90d",
    "synthetic": True,
    "github_org": ORG,
    "probe": True,
    "credential": {
        "kind": "github_classic_pat",
        "fingerprint": REF.fingerprint,
        "display": REF.display,
        "hashed_token": REF.hashed_token,
    },
}


def _ms(t: datetime) -> int:
    return int(t.timestamp() * 1000)


def _ev(n: int, t: datetime, action: str, ip: str, ua: str, **extra: Any) -> dict[str, Any]:
    return {
        "@timestamp": _ms(t),
        "_document_id": f"doc-{n:04d}",
        "action": action,
        "actor": LOGIN,
        "actor_ip": ip,
        "user_agent": ua,
        "org": ORG,
        "hashed_token": REF.hashed_token,
        "token_id": TOKEN_ID,
        "programmatic_access_type": "Personal access token (classic)",
        **extra,
    }


ATTACK = [
    (
        datetime(2026, 12, 11, 10, 5, 0, tzinfo=UTC),
        "repo.download_zip",
        {"repo": f"{ORG}/app"},
        None,
    ),
    (
        datetime(2026, 12, 11, 10, 5, 2, tzinfo=UTC),
        "repo.download_zip",
        {"repo": f"{ORG}/infra"},
        None,
    ),
    (
        datetime(2026, 12, 11, 10, 5, 9, tzinfo=UTC),
        "hook.create",
        {"repo": f"{ORG}/infra", "hook_id": HOOK_ID},
        {"kind": "webhook", "id": HOOK_ID},
    ),
    (
        datetime(2026, 12, 11, 10, 5, 15, tzinfo=UTC),
        "public_key.create",
        {"repo": f"{ORG}/infra", "fingerprint": DEPLOY_KEY},
        {"kind": "ssh_key", "id": DEPLOY_KEY},
    ),
]


def audit_events() -> list[dict[str, Any]]:
    events = [
        _ev(
            d,
            datetime(2026, 12, 11, 7, 0, tzinfo=UTC) - timedelta(days=d),
            "pull_request.create",
            CI_IP,
            CI_UA,
            repo=f"{ORG}/app",
        )
        for d in range(1, 5)
    ]
    for n, (t, action, extra, _) in enumerate(ATTACK, start=10):
        events.append(_ev(n, t, action, AGENT_IP, AGENT_UA, **extra))
    # Reflex's own call, made while investigating: tagged with its user agent.
    events.append(
        _ev(
            30,
            datetime(2026, 12, 11, 10, 39, tzinfo=UTC),
            "repo.access",
            "192.0.2.10",
            f"reflex/{__version__} case/{CASE_ID}",
            repo=f"{ORG}/app",
        )
    )
    return sorted(events, key=lambda e: e["@timestamp"], reverse=True)  # newest first


def ground_truth() -> list[dict[str, Any]]:
    return [
        {
            "time": t.isoformat(),
            "credential": TOKEN_ID,
            "action": f"github:{action}",
            "region": None,
            "result": "success",
            "management": True,
            "creates": creates,
        }
        for t, action, _, creates in ATTACK
    ]


def calls() -> list[Recorded]:
    events = audit_events()
    url = f"{API}/orgs/{ORG}/audit-log"
    page2 = f"{url}?phrase=hashed_token&after=cursor-2&per_page=100"
    params = {
        "phrase": audit_phrase(str(REF.hashed_token), WINDOW_START),
        "include": "all",
        "per_page": "100",
    }
    return [
        recorded(
            "github",
            ORG,
            "GET",
            url,
            events[:5],
            params=params,
            headers={"link": f'<{page2}>; rel="next"'},
        ),
        recorded("github", ORG, "GET", page2, events[5:]),
        recorded(
            "github-probe",
            ORG,
            "GET",
            f"{API}/user",
            {"login": LOGIN, "id": 1001},
            headers={
                "x-oauth-scopes": "repo, workflow, read:org",
                EXPIRY_HEADER: "2027-03-01 00:00:00 UTC",
            },
        ),
        recorded(
            "github",
            ORG,
            "GET",
            f"{API}/orgs/{ORG}/memberships/{LOGIN}",
            {"role": "member", "state": "active"},
        ),
        recorded(
            "github",
            ORG,
            "GET",
            f"{API}/orgs/{ORG}/personal-access-tokens",
            [],
            params={"owner[]": LOGIN, "per_page": "100"},
        ),
    ]


def store() -> ResponseStore:
    return ResponseStore(calls())


def write(folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "meta.json").write_text(json.dumps(META, indent=2) + "\n", encoding="utf-8")
    store().save(folder)
    lines = [json.dumps(a, sort_keys=True) for a in ground_truth()]
    (folder / GROUND_TRUTH_FILE).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return folder

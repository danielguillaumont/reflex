"""AI API keys (v3.0, BUILD_PLAN 23.2) and package registry tokens (v5.0, 25.2): identify,
fingerprint and give a rotation playbook.

Stolen AI keys are resold and run up bills within hours (docs/landscape-v3.md). Reflex reads no
usage logs from these vendors, so whether the key was used is **Unknown**: a gap, never "no
activity". The playbook says where the owner looks instead.

Nothing here calls the vendor. The key is never sent anywhere, written or logged: only its kind,
fingerprint and first and last four characters are kept.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from reflex_responder.intake import REGISTRY_KINDS, CredentialKind, CredentialRef

REPORT_MD = "ai-key.md"
REPORT_JSON = "ai-key.json"


@dataclass(frozen=True)
class Vendor:
    name: str
    revoke: str
    usage: str
    replace: str
    limit: str


# TODO(verify): every console path and command below against the vendor's current docs.
VENDORS = {
    CredentialKind.OPENAI_API_KEY: Vendor(
        name="OpenAI",
        revoke="OpenAI platform, API keys page (platform.openai.com/api-keys): delete the key. "
        "A project or service account key is listed under its project.",
        usage="OpenAI platform, Usage page: requests and cost by key and project, for the time "
        "since the leak.",
        replace="A new key in a project of its own, with only the permissions the consumer "
        "needs (restricted key), stored in a secret manager, not in code.",
        limit="Project budget and usage alerts, so the next leak stops at a limit.",
    ),
    CredentialKind.GOOGLE_API_KEY: Vendor(
        name="Google",
        revoke="Google Cloud console, APIs & Services, Credentials (or Google AI Studio's API "
        "keys page): delete the key, or regenerate it.",
        usage="Google Cloud console, APIs & Services metrics and Billing reports for the key's "
        "project, for the time since the leak. Gemini usage shows under the Generative Language "
        "API.",
        replace="A new key restricted to the one API it needs and to the consumer's addresses "
        "or apps; for servers, a service account with workload identity instead of a key.",
        limit="Budget alerts and per-API quotas on the project.",
    ),
    CredentialKind.HUGGING_FACE_TOKEN: Vendor(
        name="Hugging Face",
        revoke="Hugging Face settings, Access Tokens page (huggingface.co/settings/tokens): "
        "invalidate or delete the token.",
        usage="The account's and organization's activity and billing pages: Inference usage, "
        "and repositories pushed or changed since the leak.",
        replace="A fine-grained token scoped to the repositories and permissions the consumer "
        "needs.",
        limit="Spending limits on Inference, and organization token policies.",
    ),
    CredentialKind.NPM_TOKEN: Vendor(
        name="npm",
        revoke="npmjs.com, your avatar, Access Tokens: delete the token. A worm publishes with "
        "it, so do this first.",
        usage="Every package the account can publish: versions published since the leak "
        "(npm view <package> time), and the account's and organization's audit pages. A "
        "version you didn't publish is the worm: deprecate it and tell npm.",
        replace="Trusted publishing from CI (OIDC) instead of a stored token; or a granular "
        "access token limited to the packages and the CIDR ranges that need it.",
        limit="Require two-factor authentication to publish, on the account and every package.",
    ),
    CredentialKind.PYPI_TOKEN: Vendor(
        name="PyPI",
        revoke="pypi.org, Account settings, API tokens: remove the token.",
        usage="Each project's release history since the leak, and the account's Security "
        "history. A release you didn't make: yank it and report it to PyPI.",
        replace="A trusted publisher (OIDC from CI) instead of a token; otherwise a token "
        "scoped to one project.",
        limit="Two-factor authentication, and one project per token.",
    ),
}


def folder_name(ref: CredentialRef) -> str:
    """``ai-`` (or ``registry-``) and the fingerprint's hex digits: no colon, so it works on
    Windows too."""
    prefix = "registry-" if ref.kind in REGISTRY_KINDS else "ai-"
    return prefix + ref.fingerprint.rsplit(":", 1)[-1]


def report(ref: CredentialRef, *, now: datetime, leaked_at: datetime | None) -> dict[str, object]:
    vendor = VENDORS[ref.kind]
    since = f"since {leaked_at.isoformat()}" if leaked_at else "since it could have leaked"
    return {
        "kind": ref.kind.value,
        "label": ref.label,
        "vendor": vendor.name,
        "fingerprint": ref.fingerprint,
        "display": ref.display,
        "generated_at": now.isoformat(),
        "use": "unknown",
        "why": f"Reflex reads no usage logs from {vendor.name}. Whether the key was used "
        f"{since} is Unknown: a gap, not 'no activity'.",
        "steps": [
            {"title": "Revoke it now", "where": vendor.revoke},
            {"title": f"Check use {since}", "where": vendor.usage},
            {"title": "Replace it", "where": vendor.replace},
            {"title": "Limit the next leak", "where": vendor.limit},
            {
                "title": "Find where it leaked",
                "where": "Search git history, CI logs, notebooks and chat for the first and last "
                f"four characters ({ref.display}); remove it from history once revoked.",
            },
        ],
    }


def render_md(data: dict[str, object]) -> str:
    steps = data["steps"]
    if not isinstance(steps, list):
        raise TypeError("steps must be a list")
    lines = [
        f"# {data['label']} {data['display']}",
        "",
        f"- **Fingerprint:** `{data['fingerprint']}`",
        "- **Use since the leak: Unknown.** " + str(data["why"]),
        "",
        "## Playbook",
        "",
    ]
    for n, step in enumerate(steps, 1):
        lines.append(f"{n}. **{step['title']}.** {step['where']}")
    lines.append("")
    return "\n".join(lines)


def write(data: dict[str, object], folder: Path) -> tuple[Path, Path]:
    folder.mkdir(parents=True, exist_ok=True)
    md, js = folder / REPORT_MD, folder / REPORT_JSON
    md.write_text(render_md(data), encoding="utf-8", newline="\n")
    js.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    return md, js

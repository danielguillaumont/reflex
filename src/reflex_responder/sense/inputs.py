"""Sense's side inputs: the decoy list and secret-scanner reports (BUILD_PLAN 17.3).

Scanner reports hold raw secrets. They are read into memory, turned into derived values (an AWS
key ID, a GitHub ``hashed_token``) and dropped. Nothing raw is kept, logged or raised.

Formats, checked 2026-12-11 against the tools' source:

- gitleaks (v8.30): a JSON array of findings with PascalCase keys (``RuleID``, ``Secret``,
  ``File``, ``StartLine``, ``Commit``, ``Date`` as RFC 3339, empty for directory scans).
  https://github.com/gitleaks/gitleaks/blob/master/report/finding.go
- TruffleHog (v3.100): JSON lines with ``DetectorName``, ``Raw`` (the AWS key ID, or the whole
  GitHub token) and ``SourceMetadata.Data.Git.timestamp`` as "2006-01-02 15:04:05 -0700".
  https://github.com/trufflesecurity/trufflehog/blob/main/pkg/output/json.go
- GitHub secret scanning alerts (v2.0), as ``GET /orgs/{org}/secret-scanning/alerts`` returns
  them: ``number``, ``created_at``, ``state`` (open, resolved), ``resolution``, ``secret_type``,
  ``secret``, ``publicly_leaked`` and ``repository`` with ``full_name`` and ``private``. Checked
  2026-12-14 against https://docs.github.com/en/rest/secret-scanning/secret-scanning.
- AWS Health events (v2.0), as EventBridge delivers them: ``source`` "aws.health", ``time``,
  ``detail.eventTypeCode``, ``detail.affectedEntities[].entityValue`` (AWS's schema page).
  TODO(verify): the event type for an exposed key (AWS_RISK_CREDENTIALS_EXPOSED in AWS's posts;
  one report saw AWS_RISK_IAM_QUARANTINE) and where the key ID is. AWS's sample
  (aws-samples/notify-and-remediate-exposed-access-key) reads ``detail.eventMetadata.publicKey``
  and ``userName``; its test event also lists the key in ``affectedEntities``.

The secret in a GitHub alert is hashed in memory like any other scanner's, then dropped.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

import yaml

from reflex_responder.intake import CredentialKind, classify, github_hashed_token
from reflex_responder.sense.logs import Exposure, read_bytes

AWS_KINDS = {CredentialKind.AWS_ACCESS_KEY, CredentialKind.AWS_TEMPORARY_KEY}
GITHUB_KINDS = {
    CredentialKind.GITHUB_CLASSIC_PAT,
    CredentialKind.GITHUB_FINE_GRAINED_PAT,
    CredentialKind.GITHUB_OAUTH_TOKEN,
    CredentialKind.GITHUB_APP_USER_TOKEN,
    CredentialKind.GITHUB_APP_INSTALLATION_TOKEN,
    CredentialKind.GITHUB_REFRESH_TOKEN,
}


class InputError(ValueError):
    """A decoy list or scanner report Sense can't read. Never contains file contents."""


# -- Decoys -------------------------------------------------------------------------------------


@dataclass
class HoneyList:
    """Credentials with no legitimate use: any use at all is an incident."""

    credentials: set[str] = field(default_factory=set)
    principals: set[str] = field(default_factory=set)

    def matches(self, credential: str | None, principal: str | None) -> bool:
        return (credential in self.credentials) or (principal in self.principals)

    @classmethod
    def load(cls, path: Path) -> HoneyList:
        """``honey.yaml``::

        aws_key_ids: [AKIA...]
        github_hashed_tokens: ["base64 SHA-256 of the token"]
        entra_app_ids: [guid]
        """
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            raise InputError(f"{path.name}: not a readable YAML decoy list.") from None
        if not isinstance(raw, dict):
            raise InputError(f"{path.name}: expected keys aws_key_ids, github_hashed_tokens.")
        known = {"aws_key_ids", "github_hashed_tokens", "entra_app_ids"}
        if unknown := set(raw) - known:
            raise InputError(f"{path.name}: unknown keys {sorted(unknown)}.")
        creds = {str(v) for k in ("aws_key_ids", "github_hashed_tokens") for v in raw.get(k) or []}
        apps = {str(v) for v in raw.get("entra_app_ids") or []}
        return cls(credentials=creds, principals=apps)


# -- Scanner reports -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Leak:
    """A credential a scanner found, as derived values only."""

    credential: str
    kind: CredentialKind
    found_at: datetime | None
    where: str
    scanner: str


@dataclass
class LeakReport:
    leaks: list[Leak] = field(default_factory=list)
    unmatchable: int = 0  # findings Sense can't tie to log events (Entra secrets, other kinds)
    exposures: list[Exposure] = field(default_factory=list)  # provider reports (RFX-S-007)
    resolved: int = 0  # GitHub alerts already closed: skipped

    def by_credential(self) -> dict[str, Leak]:
        """Earliest finding per credential."""
        out: dict[str, Leak] = {}
        far = datetime.max.replace(tzinfo=UTC)
        for leak in self.leaks:
            have = out.get(leak.credential)
            if have is None or (leak.found_at or far) < (have.found_at or far):
                out[leak.credential] = leak
        return out


def load_leaks(paths: list[Path]) -> LeakReport:
    report = LeakReport()
    for path in paths:
        try:
            text = read_bytes(path)
        except (OSError, UnicodeDecodeError, EOFError):
            raise InputError(f"{path.name}: can't read it.") from None
        for finding in _findings(text, path):
            if finding.get("source") == "aws.health":
                exposure = _health(finding)
                if exposure is None:
                    report.unmatchable += 1
                else:
                    report.exposures.append(exposure)
                continue
            if finding.get("reflex_loot") == 1:  # v6.0: reflex vendor loot, derived values only
                loot = _loot(finding)
                if loot is None:
                    report.unmatchable += 1
                else:
                    report.leaks.append(loot)
                continue
            if "secret_type" in finding and "number" in finding:
                if finding.get("state") != "open":
                    report.resolved += 1
                    continue
                leak = _github_alert(finding)
                if leak is None:
                    report.unmatchable += 1
                    continue
                report.leaks.append(leak)
                if _public(finding):
                    report.exposures.append(
                        Exposure(
                            leak.credential, None, leak.found_at or EPOCH, leak.scanner, leak.where
                        )
                    )
                continue
            leak = _leak(finding, path)
            if leak is None:
                report.unmatchable += 1
            else:
                report.leaks.append(leak)
    return report


EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
EXPOSED_TYPES = {"AWS_RISK_CREDENTIALS_EXPOSED", "AWS_RISK_IAM_QUARANTINE"}


def _derived(value: Any) -> tuple[CredentialKind, str] | None:
    """The derived credential for a raw secret: an AWS key ID, or a GitHub ``hashed_token``."""
    if not isinstance(value, str) or not value or value == "REDACTED":
        return None
    kind, matched = classify(value)
    if kind in AWS_KINDS:
        return kind, matched  # the key ID: not a secret
    if kind in GITHUB_KINDS:
        return kind, github_hashed_token(matched)
    return None


def _loot(f: dict[str, Any]) -> Leak | None:
    """A ``loot.jsonl`` row: already a key ID or a hashed token, never a value."""
    try:
        kind = CredentialKind(str(f.get("kind")))
    except ValueError:
        return None
    if kind not in AWS_KINDS and kind not in GITHUB_KINDS:
        return None  # Sense can't tie the others to log events
    return Leak(
        str(f["credential"]),
        kind,
        _rfc3339(f.get("found_at")),
        str(f.get("where") or "an export"),
        "reflex vendor loot",
    )


def _github_alert(f: dict[str, Any]) -> Leak | None:
    derived = _derived(f.get("secret"))
    if derived is None:
        return None  # hidden (hide_secret), or a kind Sense can't tie to logs
    repo = (f.get("repository") or {}).get("full_name") or "a repository"
    where = f"{repo} (alert {f.get('number')})"
    return Leak(
        derived[1], derived[0], _rfc3339(f.get("created_at")), where, "GitHub secret scanning"
    )


def _public(f: dict[str, Any]) -> bool:
    if f.get("publicly_leaked") is True:
        return True
    return (f.get("repository") or {}).get("private") is False


def _health(e: dict[str, Any]) -> Exposure | None:
    detail = e.get("detail") or {}
    if detail.get("eventTypeCode") not in EXPOSED_TYPES:
        return None
    meta = detail.get("eventMetadata") or {}
    candidates = [meta.get("publicKey")]
    candidates += [
        x.get("entityValue") for x in detail.get("affectedEntities") or [] if isinstance(x, dict)
    ]
    candidates += list(e.get("resources") or [])
    key = next((c for c in candidates if isinstance(c, str) and c.startswith("AKIA")), None)
    user = meta.get("userName")
    account = meta.get("accountId") or e.get("account")
    principal = f"arn:aws:iam::{account}:user/{user}" if user and account else None
    if key is None and principal is None:
        return None
    at = _rfc3339(e.get("time")) or _http_date(detail.get("startTime"))
    if at is None:
        return None
    where = meta.get("exposedUrl") or None
    return Exposure(key, principal, at, f"AWS Health ({detail['eventTypeCode']})", where)


def _http_date(value: Any) -> datetime | None:
    """AWS Health's startTime, such as "Wed, 12 Feb 2025 00:37:54 GMT"."""
    if not value:
        return None
    try:
        return parsedate_to_datetime(str(value)).astimezone(UTC)
    except (TypeError, ValueError):
        return None


def _findings(text: str, path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = []
        for n, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                data.append(json.loads(line))
            except json.JSONDecodeError:
                raise InputError(f"{path.name}: line {n} isn't JSON.") from None
    if data is None:  # gitleaks writes null for a nil slice
        return []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list) or not all(isinstance(d, dict) for d in data):
        raise InputError(
            f"{path.name}: not a gitleaks, TruffleHog, GitHub secret scanning or AWS Health report."
        )
    return data


def _leak(f: dict[str, Any], path: Path) -> Leak | None:
    if "RuleID" in f:
        scanner, value = "gitleaks", f.get("Secret")
        found_at = _rfc3339(f.get("Date"))
        commit = str(f.get("Commit") or "")[:7]
        where = f"{f.get('File')}:{f.get('StartLine')}" + (f" @ {commit}" if commit else "")
    elif "DetectorName" in f:
        scanner, value = "trufflehog", f.get("Raw")
        git = ((f.get("SourceMetadata") or {}).get("Data") or {}).get("Git") or {}
        found_at = _git_time(git.get("timestamp"))
        commit = str(git.get("commit") or "")[:7]
        where = f"{git.get('file')}:{git.get('line')}" + (f" @ {commit}" if commit else "")
    else:
        raise InputError(f"{path.name}: a finding is neither gitleaks nor TruffleHog.")
    if not isinstance(value, str) or not value or value == "REDACTED":
        return None
    kind, matched = classify(value)
    if kind in AWS_KINDS:
        credential = matched  # the key ID: not a secret
    elif kind in GITHUB_KINDS:
        credential = github_hashed_token(matched)
    else:
        return None  # Entra secrets can't be tied to sign-ins: logs carry key IDs, not secrets
    return Leak(credential, kind, found_at, where, scanner)


def _rfc3339(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(UTC)
    except ValueError:
        return None


def _git_time(value: Any) -> datetime | None:
    """TruffleHog writes "2026-12-01 10:00:00 +0000", older versions with a zone name after."""
    if not value:
        return None
    parts = str(value).split(" ")
    try:
        return datetime.strptime(" ".join(parts[:3]), "%Y-%m-%d %H:%M:%S %z").astimezone(UTC)
    except ValueError:
        return None

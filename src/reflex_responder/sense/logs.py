"""Read exported log files into Events (BUILD_PLAN 17.1).

Formats, told apart by shape:

- CloudTrail as delivered to S3: ``{"Records": [...]}``, plain or gzip.
- ``aws cloudtrail lookup-events`` output: ``{"Events": [{"CloudTrailEvent": "<json>"}]}``.
- Entra service principal sign-ins from Graph: ``{"value": [...]}`` or a bare list.
- Entra directory audits from Graph (v2.0): the same shapes. Only credentials added to an app
  are read; the rest are skipped.
- GitHub org audit log: a JSON list (export) or JSON lines (stream).
- Reflex's own ``timeline.jsonl``.
- GitHub workflow runs (v7.0): ``{"workflow_runs": [...]}`` as the REST API lists them. They
  are not events: they say who started an agent's workflow (``RFX-S-017``).
- People's records (v8.0): a person's Entra sign-ins, devices and security info, GitHub OAuth
  token use and IAM Identity Center events are read by ``sessions.signins`` into
  ``LogFile.people``, never into events, so no credential detector sees them
  (``RFX-S-019``, ``RFX-S-020``).

Records that name no credential (an AWS service acting on its own, a person in the GitHub web
UI) are counted as skipped: Sense works per credential.

TODO(verify): GitHub doesn't document whether a JSON export or a streamed ``.json.log.gz`` is
a list or JSON lines, nor whether exports carry ``@timestamp`` or only ``created_at``; Entra
doesn't document its admin-center JSON download. Both shapes are accepted for each.
"""

from __future__ import annotations

import gzip
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from reflex_responder.models import Event
from reflex_responder.providers.aws_trace import is_caller_call, to_event
from reflex_responder.providers.entra import signin_event
from reflex_responder.providers.github import audit_event
from reflex_responder.sense import salesforce
from reflex_responder.sense.salesforce import Pull

if TYPE_CHECKING:
    from reflex_responder.sessions.signins import Records
    from reflex_responder.trust.exchanges import Exchange

GZIP_MAGIC = b"\x1f\x8b"


class LogFormatError(ValueError):
    """A file Sense can't read. The message names the file, never its contents."""


# Calls whose responseElements name a new credential, as AWS's CloudTrail examples show for
# AssumeRoleWithSAML and AssumeRoleWithWebIdentity (checked 2026-12-17, docs/landscape-v9.md).
# https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html
SESSION_ISSUERS = {
    "AssumeRole",
    "AssumeRoleWithSAML",
    "AssumeRoleWithWebIdentity",
    "GetSessionToken",
    "GetFederationToken",
}


@dataclass(frozen=True)
class Issuance:
    """A credential created by a logged call: who made it, from where, and when."""

    child: str
    parent: str | None  # the access key that made the call; None for SAML and web identity
    op: str
    at: datetime
    ip: str | None
    role_arn: str | None = None


@dataclass(frozen=True)
class Made:
    """A credential (or a foothold such as a deploy key) one credential made: what lineage
    containment follows (BUILD_PLAN 22.2).

    ``kind`` is ``access-key``, ``session``, ``app-secret``, ``deploy-key`` or ``webhook``.
    ``parent`` is the credential that made it; for Entra, the app ID that made the change.
    ``owner`` is what the child belongs to: the IAM user ARN of a new access key, the role ARN
    of a session, the app ID of a new secret, the repository of a deploy key or webhook."""

    credential: str
    parent: str
    kind: str
    at: datetime
    op: str
    owner: str | None


@dataclass(frozen=True)
class Exposure:
    """A provider's report that a credential was exposed (v2.0 leak watch, ``RFX-S-007``): the
    earliest signal there is, before anyone uses it. ``credential`` is an AWS key ID or a GitHub
    ``hashed_token``; when a report names only an IAM user, ``principal`` is its ARN and the
    detector looks up that user's keys."""

    credential: str | None
    principal: str | None
    at: datetime
    by: str
    where: str | None = None
    # v3.0: False when the report's source can't be trusted to be the provider (anyone with
    # iam:AttachUserPolicy can attach AWS's quarantine policy).
    confirmed: bool = True


@dataclass
class LogFile:
    path: Path
    format: str
    events: list[Event]
    skipped: int = 0
    issued: list[Issuance] = field(default_factory=list)
    made: list[Made] = field(default_factory=list)
    exposures: list[Exposure] = field(default_factory=list)
    impairments: list[Impairment] = field(default_factory=list)  # v3.0
    trail_buckets: set[str] = field(default_factory=set)  # v3.0: buckets trails write to
    footholds: list[Foothold] = field(default_factory=list)  # v3.0
    pulls: list[Pull] = field(default_factory=list)  # v6.0: rows an integration read
    runs: list[WorkflowRun] = field(default_factory=list)  # v7.0: who started which workflow
    secret_reads: list[SecretRead] = field(default_factory=list)  # v7.0: secrets read
    people: Records | None = None  # v8.0: people's sign-ins and what followed them
    exchanges: list[Exchange] = field(default_factory=list)  # v9.0: web identity exchanges


@dataclass(frozen=True)
class Foothold:
    """Access that outlives a rotated key (v3.0, ``RFX-S-011``): a user, a password, an identity
    provider, a trust policy, a grant, a federated domain, a runner. ``credential`` made it;
    ``target`` is what it made or changed."""

    provider: str
    credential: str
    principal: str | None
    at: datetime
    op: str
    what: str
    target: str
    ok: bool = True
    ip: str | None = None
    raw_ref: str | None = None

    @property
    def made(self) -> Made:
        """The foothold as a lineage child, for a human to remove (Tier 2)."""
        return Made(
            f"{self.op}:{self.target}", self.credential, f"{self.provider}-foothold", self.at,
            self.op, self.principal,
        )  # fmt: skip


# AWS calls that leave access behind when the key that made them is switched off, from incident
# write-ups (docs/landscape-v3.md). Each maps to what it does and the request field naming its
# target. TODO(verify): Lambda's event name (CloudTrail writes AddPermission with a version
# suffix), the Identity Center event source, and GetWebIdentityToken's event name.
AWS_FOOTHOLDS: dict[str, tuple[str, tuple[str, ...]]] = {
    "iam:CreateUser": ("created an IAM user", ("userName",)),
    "iam:CreateLoginProfile": ("gave a user a console password", ("userName",)),
    "iam:UpdateLoginProfile": ("changed a user's console password", ("userName",)),
    "iam:CreateRole": ("created a role", ("roleName",)),
    "iam:UpdateAssumeRolePolicy": ("changed who can assume a role", ("roleName",)),
    "iam:CreateOpenIDConnectProvider": ("added an OIDC identity provider", ("url",)),
    "iam:AddClientIDToOpenIDConnectProvider": (
        "trusted a new client on an identity provider",
        ("openIDConnectProviderArn",),
    ),
    "iam:CreateSAMLProvider": ("added a SAML identity provider", ("name",)),
    "rolesanywhere:CreateTrustAnchor": ("created a Roles Anywhere trust anchor", ("name",)),
    "rolesanywhere:CreateProfile": ("created a Roles Anywhere profile", ("name",)),
    "kms:CreateGrant": ("granted use of a KMS key", ("keyId",)),
    "sso:CreateAccountAssignment": ("gave Identity Center access to an account", ("targetId",)),
    "lambda:AddPermission": ("let another principal call a function", ("functionName",)),
    "organizations:LeaveOrganization": ("took the account out of its organization", ()),
    "sts:GetFederationToken": ("minted a federation token", ("name",)),
    "sts:GetWebIdentityToken": ("minted a token for an outside service", ()),
}
# Only when the request turns termination protection on.
# TODO(verify): ModifyInstanceAttribute's requestParameters shape for disableApiTermination.
PROTECTION = "ec2:ModifyInstanceAttribute"


def aws_foothold(r: dict[str, Any], event: Event) -> Foothold | None:
    action = event.action
    if action.startswith("lambda:AddPermission"):
        action = "lambda:AddPermission"
    req = r.get("requestParameters") or {}
    if action == PROTECTION:
        flag = req.get("disableApiTermination")
        if not (flag is True or (isinstance(flag, dict) and flag.get("value") is True)):
            return None
        what, target = "turned on termination protection", str(req.get("instanceId") or "")
    elif action in AWS_FOOTHOLDS:
        what, keys = AWS_FOOTHOLDS[action]
        target = next((str(req[k]) for k in keys if req.get(k)), "") or event.target or "-"
    else:
        return None
    if event.credential_id is None:
        return None
    return Foothold(
        "aws", event.credential_id, event.principal, event.time, action, what, target,
        event.result.value == "success", event.ip, event.raw_ref,
    )  # fmt: skip


# Entra directory audit activities that leave access behind (Midnight Blizzard, Storm-0501).
# TODO(verify): activity display names in Microsoft's audit activity reference.
ENTRA_FOOTHOLDS = {
    "add app role assignment to service principal": "granted an app role",
    "add delegated permission grant": "granted delegated permissions",
    "consent to application": "consented to an application",
    "add owner to service principal": "added an owner to a service principal",
    "add owner to application": "added an owner to an application",
    "add service principal": "created a service principal",
    "set domain authentication": "changed a domain's authentication (federation)",
    "set federation settings on domain": "changed a domain's federation settings",
    "add federated identity credential": "added a federated credential to an app",
}


def entra_foothold(r: dict[str, Any]) -> Foothold | None:
    activity = " ".join(str(r.get("activityDisplayName") or "").casefold().split())
    what = ENTRA_FOOTHOLDS.get(activity)
    if what is None:
        return None
    app = ((r.get("initiatedBy") or {}).get("app")) or {}
    initiator = app.get("appId")
    if not initiator:
        return None  # a person did it: Sense follows app credentials
    targets = [t for t in r.get("targetResources") or [] if isinstance(t, dict)]
    target = next((str(t.get("displayName") or t.get("id")) for t in targets), "-")
    when = datetime.fromisoformat(str(r["activityDateTime"]).replace("Z", "+00:00"))
    ok = str(r.get("result") or "success").casefold() == "success"
    return Foothold(
        "entra", str(initiator), str(initiator), when, activity, what, target, ok,
        app.get("ipAddress"), f"entra:audit:{r.get('id', '')}",
    )  # fmt: skip


# GitHub audit log actions that leave access behind, beside the deploy key and webhook lineage
# already follows. TODO(verify): action names in GitHub's audit log event reference.
GITHUB_FOOTHOLDS = {
    "public_key.create": "added a deploy key",
    "hook.create": "added a webhook",
    "org.add_member": "added an organization member",
    "org.invite_member": "invited an organization member",
    "repo.add_member": "added a repository collaborator",
    "org.register_self_hosted_runner": "registered a self-hosted runner",
    "repo.register_self_hosted_runner": "registered a self-hosted runner",
    "integration_installation.create": "installed a GitHub App",
}


def github_foothold_signal(e: Event) -> Foothold | None:
    name = e.action.split(":", 1)[-1]
    what = GITHUB_FOOTHOLDS.get(name)
    if what is None or e.credential_id is None:
        return None
    return Foothold(
        "github", e.credential_id, e.principal, e.time, name, what, e.target or "-",
        e.result.value == "success", e.ip, e.raw_ref,
    )  # fmt: skip


@dataclass(frozen=True)
class Impairment:
    """A call that turns a defence off or down (v3.0, ``RFX-S-010``). ``bucket`` is set for a
    bucket change, which only counts when the bucket is one a trail writes to."""

    action: str
    what: str
    at: datetime
    credential: str
    principal: str | None
    ok: bool
    raw_ref: str | None
    ip: str | None
    bucket: str | None = None


# What each call does to a defence. Event names are CloudTrail's, checked against the services'
# API references; the S3, Event Data Store and GuardDuty filter names are marked to verify.
IMPAIRS = {
    "cloudtrail:StopLogging": "stopped a trail",
    "cloudtrail:DeleteTrail": "deleted a trail",
    "cloudtrail:UpdateTrail": "changed where or what a trail logs",
    "cloudtrail:PutEventSelectors": "changed which events a trail records",
    # TODO(verify): CloudTrail Lake event names for stopping or deleting an event data store.
    "cloudtrail:StopEventDataStoreIngestion": "stopped a CloudTrail Lake event data store",
    "cloudtrail:DeleteEventDataStore": "deleted a CloudTrail Lake event data store",
    "guardduty:DeleteDetector": "deleted GuardDuty",
    "guardduty:CreateIPSet": "added a GuardDuty trusted IP list",
    "guardduty:UpdateIPSet": "changed a GuardDuty trusted IP list",
    "guardduty:DisassociateFromAdministratorAccount": "left the GuardDuty administrator",
    "guardduty:DisassociateFromMasterAccount": "left the GuardDuty administrator",
    "config:StopConfigurationRecorder": "stopped AWS Config",
    "config:DeleteConfigurationRecorder": "deleted AWS Config's recorder",
    "config:DeleteDeliveryChannel": "deleted AWS Config's delivery channel",
    "bedrock:DeleteModelInvocationLoggingConfiguration": "turned off model invocation logging",
    "ec2:DeleteFlowLogs": "deleted VPC flow logs",
    "securityhub:DisableSecurityHub": "turned off Security Hub",
}
# Only when the request turns the detector off, or makes a filter archive findings.
# TODO(verify): requestParameters field names for UpdateDetector (enable) and CreateFilter (action).
IMPAIRS_IF = {
    "guardduty:UpdateDetector": ("enable", False, "turned GuardDuty off"),
    "guardduty:CreateFilter": ("action", "ARCHIVE", "added a GuardDuty filter archiving findings"),
    "guardduty:UpdateFilter": ("action", "ARCHIVE", "made a GuardDuty filter archive findings"),
}
# A change to a trail's bucket can stop delivery or delete the logs.
# TODO(verify): CloudTrail's event name for PutBucketLifecycleConfiguration (PutBucketLifecycle).
BUCKET_IMPAIRS = {
    "s3:PutBucketLifecycle": "set a lifecycle rule on a trail's bucket",
    "s3:PutBucketLifecycleConfiguration": "set a lifecycle rule on a trail's bucket",
    "s3:PutBucketPolicy": "changed the policy of a trail's bucket",
    "s3:DeleteBucketPolicy": "deleted the policy of a trail's bucket",
    "s3:DeleteBucket": "deleted a trail's bucket",
}


def impairment(r: dict[str, Any], event: Event) -> Impairment | None:
    req = r.get("requestParameters") or {}
    what = IMPAIRS.get(event.action)
    if event.action in IMPAIRS_IF:
        key, value, text = IMPAIRS_IF[event.action]
        what = text if req.get(key) == value else None
    bucket = None
    if event.action in BUCKET_IMPAIRS:
        what, bucket = BUCKET_IMPAIRS[event.action], str(req.get("bucketName") or "")
    if what is None or event.credential_id is None:
        return None
    return Impairment(
        event.action,
        what,
        event.time,
        event.credential_id,
        event.principal,
        event.result.value == "success",
        event.raw_ref,
        event.ip,
        bucket or None,
    )


def trail_bucket(r: dict[str, Any]) -> str | None:
    """The bucket a trail is created or updated to write to."""
    if r.get("eventSource") != "cloudtrail.amazonaws.com":
        return None
    if r.get("eventName") not in ("CreateTrail", "UpdateTrail"):
        return None
    name = (r.get("requestParameters") or {}).get("s3BucketName")
    return str(name) if name else None


@dataclass(frozen=True)
class WorkflowRun:
    """One workflow run: who started it, and on what (v7.0)."""

    id: str
    repo: str
    path: str  # .github/workflows/<file>
    event: str
    actor: str | None  # triggering_actor: who started this run, or re-ran it
    time: datetime
    raw_ref: str


def workflow_run(r: dict[str, Any]) -> WorkflowRun | None:
    """TODO(verify): ``triggering_actor``, ``path`` and ``run_started_at`` in GitHub's "List
    workflow runs for a repository" response."""
    repo = r.get("repository")
    name = repo.get("full_name") if isinstance(repo, dict) else None
    path = r.get("path")
    raw = r.get("run_started_at") or r.get("created_at")
    if not isinstance(name, str) or not isinstance(path, str) or not isinstance(raw, str):
        return None
    try:
        t = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    who = next(
        (
            str(a["login"])
            for a in (r.get("triggering_actor"), r.get("actor"))
            if isinstance(a, dict) and isinstance(a.get("login"), str)
        ),
        None,
    )
    return WorkflowRun(
        id=str(r.get("id", "")),
        repo=name,
        path=path.split("@", 1)[0],
        event=str(r.get("event") or "unknown"),
        actor=who,
        time=t if t.tzinfo else t.replace(tzinfo=UTC),
        raw_ref=f"github-run:{name}:{r.get('id', '')}",
    )


@dataclass(frozen=True)
class SecretRead:
    """A credential reading secret values out of a store (v7.0, ``RFX-S-018``)."""

    time: datetime
    credential: str
    principal: str | None
    ip: str | None
    action: str
    secrets: tuple[str, ...]
    raw_ref: str | None


# What reads a secret's value. SSM reads count only with decryption.
# TODO(verify): requestParameters field names: secretId, secretIdList, name, names, path and
# withDecryption, in the Secrets Manager and Systems Manager CloudTrail references.
SECRET_READS = {
    "secretsmanager:GetSecretValue": ("secretId",),
    "secretsmanager:BatchGetSecretValue": ("secretIdList",),
    "ssm:GetParameter": ("name",),
    "ssm:GetParameters": ("names",),
    "ssm:GetParametersByPath": ("path",),
}


def secret_read(r: dict[str, Any], event: Event) -> SecretRead | None:
    keys = SECRET_READS.get(event.action)
    if keys is None or event.result.value != "success" or not event.credential_id:
        return None
    req = r.get("requestParameters") or {}
    if not isinstance(req, dict):
        return None
    if event.action.startswith("ssm:") and req.get("withDecryption") is not True:
        return None
    names: list[str] = []
    for key in keys:
        value = req.get(key)
        items = value if isinstance(value, list) else [value]
        names += [str(v) for v in items if isinstance(v, str) and v]
    if event.action == "ssm:GetParametersByPath":
        names = [f"{n.rstrip('/')}/*" for n in names]
    if not names:
        return None
    return SecretRead(
        time=event.time,
        credential=event.credential_id,
        principal=event.principal,
        ip=event.ip,
        action=event.action,
        secrets=tuple(dict.fromkeys(names)),
        raw_ref=event.raw_ref,
    )


def read_bytes(path: Path) -> str:
    data = path.read_bytes()
    if data[:2] == GZIP_MAGIC:
        data = gzip.decompress(data)
    return data.decode("utf-8-sig")


def load(path: Path) -> LogFile:
    """Read one file. Raises LogFormatError for anything it doesn't recognise."""
    try:
        text = read_bytes(path)
    except (OSError, UnicodeDecodeError, EOFError) as exc:
        raise LogFormatError(f"{path.name}: can't read it ({type(exc).__name__}).") from None
    if salesforce.is_event_log(text):
        events, pulls, skipped = salesforce.read(path, text)
        return LogFile(path, "salesforce-eventlog", events, skipped=skipped, pulls=pulls)
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError:
        data = _json_lines(text, path)
    if isinstance(data, dict):
        if isinstance(data.get("workflow_runs"), list):
            out = LogFile(path, "github-runs", [])
            for item in data["workflow_runs"]:
                run = workflow_run(item) if isinstance(item, dict) else None
                if run is None:
                    out.skipped += 1
                else:
                    out.runs.append(run)
            return out
        if isinstance(data.get("Records"), list):
            return _records(path, "cloudtrail", data["Records"])
        if isinstance(data.get("Events"), list):
            raw = [_lookup_record(item, path) for item in data["Events"]]
            return _records(path, "cloudtrail-lookup", raw)
        if isinstance(data.get("value"), list):
            values = data["value"]
            audits = bool(values) and isinstance(values[0], dict) and _is_audit(values[0])
            return _records(path, "entra-audit" if audits else "entra-signins", values)
        data = [data]
    if isinstance(data, list):
        return _records(path, "records", data)
    raise LogFormatError(f"{path.name}: not a log format Sense reads.")


def load_all(paths: list[Path]) -> list[LogFile]:
    return [load(p) for p in paths]


def from_records(name: str, records: list[Any]) -> LogFile:
    """Read records already in memory, exactly as ``load`` reads a file of them. The race uses
    it to hand Sense each record as it is delivered."""
    return _records(Path(name), "records", records)


def _json_lines(text: str, path: Path) -> list[Any]:
    out = []
    for n, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            raise LogFormatError(f"{path.name}: line {n} isn't JSON.") from None
    return out


def _lookup_record(item: Any, path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(item["CloudTrailEvent"])
    except (TypeError, KeyError, json.JSONDecodeError):
        raise LogFormatError(f"{path.name}: an Events entry has no CloudTrailEvent.") from None
    if not isinstance(raw, dict):
        raise LogFormatError(f"{path.name}: a CloudTrailEvent isn't an object.")
    return raw


def _records(path: Path, fmt: str, records: list[Any]) -> LogFile:
    out = LogFile(path, fmt, [])
    kinds = set()
    for n, r in enumerate(records, start=1):
        if not isinstance(r, dict):
            raise LogFormatError(f"{path.name}: record {n} isn't an object.")
        kind = record_kind(r)
        if kind is None:
            raise LogFormatError(f"{path.name}: record {n} isn't a log format Sense reads.")
        kinds.add(kind)
        if kind == "cloudtrail" and (exposed := quarantined(r)) is not None:
            out.exposures.append(exposed)
        if kind == "cloudtrail" and (issued := issuance(r)) is not None:
            out.issued.append(issued)
            out.made.append(_made_by_aws(issued, r))
        elif (kind == "entra-audit" and (child := entra_credential_added(r)) is not None) or (
            kind == "github-audit" and (child := github_foothold(r)) is not None
        ):
            out.made.append(child)
        event = to_sense_event(kind, r)
        if kind == "cloudtrail" and (bucket := trail_bucket(r)) is not None:
            out.trail_buckets.add(bucket)
        if event is None:
            out.skipped += 1
        else:
            out.events.append(event)
            if kind == "cloudtrail" and (hit := impairment(r, event)) is not None:
                out.impairments.append(hit)
            if kind == "cloudtrail" and (read := secret_read(r, event)) is not None:
                out.secret_reads.append(read)
            hold = (
                aws_foothold(r, event)
                if kind == "cloudtrail"
                else github_foothold_signal(event)
                if kind == "github-audit"
                else None
            )
            if hold is not None:
                _hold(out, hold)
        if kind == "entra-audit" and (hold := entra_foothold(r)) is not None:
            _hold(out, hold)
    if fmt == "records":
        out.format = "+".join(sorted(kinds)) or "empty"
    from reflex_responder.sessions.signins import from_records as people_of  # no import cycle
    from reflex_responder.trust.exchanges import from_records as exchanges_of

    out.people = people_of(records)
    out.exchanges = exchanges_of(records)
    return out


def _hold(out: LogFile, hold: Foothold) -> None:
    """Keep a foothold for ``RFX-S-011``, and a successful one as a lineage child, unless
    lineage already follows it as a deploy key or webhook (v2.0)."""
    out.footholds.append(hold)
    if hold.ok and not (hold.provider == "github" and hold.op in FOOTHOLDS):
        out.made.append(hold.made)


def _is_audit(r: dict[str, Any]) -> bool:
    return "activityDateTime" in r and "activityDisplayName" in r


def record_kind(r: dict[str, Any]) -> str | None:
    if "eventSource" in r and "eventTime" in r:
        return "cloudtrail"
    if _is_audit(r):
        return "entra-audit"
    if "action" in r and ("@timestamp" in r or "created_at" in r) and "source" not in r:
        return "github-audit"
    if "createdDateTime" in r and "appId" in r:
        return "entra-signins"
    if {"time", "source", "action"} <= r.keys():
        return "reflex-timeline"
    return None


def to_sense_event(kind: str, r: dict[str, Any]) -> Event | None:
    if kind == "cloudtrail":
        return _cloudtrail(r)
    if kind == "github-audit":
        return _github(r)
    if kind == "entra-signins":
        return _entra(r)
    if kind == "entra-audit":
        return None  # read for lineage only (Made), not as a credential's use
    event = Event.model_validate(r)
    return event if event.credential_id else None


def issuance(r: dict[str, Any]) -> Issuance | None:
    """The credential a CloudTrail record created, if any (sessions and new access keys)."""
    name = r.get("eventName")
    resp = r.get("responseElements") or {}
    if not isinstance(resp, dict) or r.get("errorCode"):
        return None
    if name in SESSION_ISSUERS:
        child = (resp.get("credentials") or {}).get("accessKeyId")
        role = (r.get("requestParameters") or {}).get("roleArn")
    elif name == "CreateAccessKey":
        # TODO(verify): no AWS example; field names follow the API response (see aws_trace).
        child = (resp.get("accessKey") or {}).get("accessKeyId")
        role = None
    else:
        return None
    if not child:
        return None
    return Issuance(
        child=str(child),
        parent=(r.get("userIdentity") or {}).get("accessKeyId") or None,
        op=str(name),
        at=datetime.fromisoformat(str(r["eventTime"]).replace("Z", "+00:00")),
        ip=r.get("sourceIPAddress"),
        role_arn=role,
    )


# AWS attaches this managed policy to a user whose key it found exposed (AWS managed policy
# reference; Datadog's and Elastic's rules key on AttachUserPolicy with it). V3 is current;
# the prefix also matches earlier and later versions. TODO(verify): the attaching identity.
QUARANTINE = "AWSCompromisedKeyQuarantine"


def quarantined(r: dict[str, Any]) -> Exposure | None:
    if r.get("eventName") != "AttachUserPolicy" or r.get("errorCode"):
        return None
    req = r.get("requestParameters") or {}
    if QUARANTINE not in str(req.get("policyArn") or ""):
        return None
    user = req.get("userName")
    account = r.get("recipientAccountId") or (r.get("userIdentity") or {}).get("accountId")
    if not user or not account:
        return None
    at = datetime.fromisoformat(str(r["eventTime"]).replace("Z", "+00:00"))
    policy = str(req["policyArn"]).rsplit("/", 1)[-1]
    target = f"arn:aws:iam::{account}:user/{user}"
    if by_aws(r):
        return Exposure(None, target, at, f"AWS ({policy} attached)")
    who = r.get("userIdentity") or {}
    actor = who.get("arn") or who.get("principalId") or "an unknown identity"
    return Exposure(None, target, at, f"{actor} ({policy} attached, not by AWS)", confirmed=False)


def by_aws(r: dict[str, Any]) -> bool:
    """AWS itself made the call, not a user or role in the account. Until v3.0 any attachment
    counted, so anyone allowed iam:AttachUserPolicy could frame a user.
    TODO(verify): the userIdentity AWS writes when it attaches the quarantine policy; taken here
    as an AWS service identity (``type`` AWSService, or ``invokedBy`` an AWS service)."""
    who = r.get("userIdentity") or {}
    invoked = str(who.get("invokedBy") or r.get("invokedBy") or "")
    return who.get("type") == "AWSService" or invoked.endswith(".amazonaws.com")


def _made_by_aws(i: Issuance, r: dict[str, Any]) -> Made:
    if i.op == "CreateAccessKey":
        who = r.get("userIdentity") or {}
        user = (r.get("requestParameters") or {}).get("userName")
        account = who.get("accountId") or r.get("recipientAccountId")
        # Without userName the key is the caller's own (IAM API reference, CreateAccessKey).
        owner = f"arn:aws:iam::{account}:user/{user}" if user and account else who.get("arn")
        kind = "access-key"
    else:
        owner, kind = i.role_arn, "session"
    return Made(i.child, i.parent or "", kind, i.at, i.op, owner)


# Graph directoryAudit fields (activityDateTime, activityDisplayName, initiatedBy,
# targetResources, modifiedProperties) are from the Graph v1.0 resource reference. The activity
# name is from Microsoft's audit activity reference and Elastic's and Datadog's rules.
# TODO(verify): where a new password credential's keyId appears (assumed: modifiedProperties
# "KeyDescription", as "[KeyIdentifier=<guid>,KeyType=Password,...]") and whether the target's
# appId is in modifiedProperties ("AppId"); with neither, the initiating app is the owner when
# it changed itself.
CREDENTIAL_ADDED = ("certificates and secrets management", "add service principal credentials")
KEY_ID = re.compile(r"KeyIdentifier=([0-9a-fA-F-]{36})")


def entra_credential_added(r: dict[str, Any]) -> Made | None:
    activity = str(r.get("activityDisplayName") or "").casefold()
    if not any(a in activity for a in CREDENTIAL_ADDED):
        return None
    if str(r.get("result") or "success").casefold() != "success":
        return None
    app = ((r.get("initiatedBy") or {}).get("app")) or {}
    initiator = app.get("appId")
    if not initiator:
        return None  # a person added it: out of lineage's reach (the parent is an app)
    targets = [t for t in r.get("targetResources") or [] if isinstance(t, dict)]
    key_id = owner = None
    for target in targets:
        for prop in target.get("modifiedProperties") or []:
            name = str(prop.get("displayName") or "")
            value = str(prop.get("newValue") or "")
            if name == "KeyDescription" and (m := KEY_ID.search(value)):
                key_id = m.group(1)
            elif name == "AppId" and value.strip('"'):
                owner = value.strip('"[] ')
        if owner is None and target.get("displayName") == app.get("displayName"):
            owner = initiator
    when = datetime.fromisoformat(str(r["activityDateTime"]).replace("Z", "+00:00"))
    credential = key_id or f"{owner or initiator}:credential-added:{r.get('id', when.isoformat())}"
    return Made(credential, str(initiator), "app-secret", when, "addPassword", owner)


# GitHub audit log actions for a deploy key and a repository webhook, from GitHub's audit log
# events reference. TODO(verify): the fields naming the new key (assumed ``fingerprint``) and
# hook (assumed ``hook_id``).
FOOTHOLDS = {"public_key.create": "deploy-key", "hook.create": "webhook"}


def github_foothold(r: dict[str, Any]) -> Made | None:
    kind = FOOTHOLDS.get(str(r.get("action")))
    parent = r.get("hashed_token")
    if kind is None or not parent:
        return None
    ts = r.get("@timestamp", r.get("created_at"))
    if isinstance(ts, str) and not ts.isdigit():
        when = datetime.fromisoformat(ts).astimezone(UTC)
    else:
        when = datetime.fromtimestamp(int(ts or 0) / 1000, tz=UTC)
    name = r.get("fingerprint") if kind == "deploy-key" else r.get("hook_id")
    credential = str(
        name or f"{kind}:{r.get('repo')}:{r.get('_document_id', int(when.timestamp()))}"
    )
    return Made(credential, str(parent), kind, when, str(r.get("action")), r.get("repo"))


def _cloudtrail(r: dict[str, Any]) -> Event | None:
    if not is_caller_call(r):
        return None
    who = r.get("userIdentity") or {}
    key = who.get("accessKeyId")
    if not key:
        return None
    event = to_event(r, str(r.get("awsRegion") or ""), str(key)).event
    event.principal = who.get("arn") or who.get("userName")
    return event


def _github(r: dict[str, Any]) -> Event | None:
    # The hashed token is the credential: it's what a leak or honey list can name.
    credential = r.get("hashed_token") or r.get("token_id")
    if not credential:
        return None
    # Both are UTC epoch milliseconds in GitHub's docs; ISO text is tolerated as well.
    ts = r.get("@timestamp", r.get("created_at"))
    if isinstance(ts, str) and not ts.isdigit():
        ts = int(datetime.fromisoformat(ts).astimezone(UTC).timestamp() * 1000)
    return audit_event({**r, "@timestamp": ts}, str(credential))


def _entra(r: dict[str, Any]) -> Event | None:
    types = r.get("signInEventTypes")
    if isinstance(types, list) and types and "servicePrincipal" not in types:
        return None  # a person's sign-in: out of scope for v0.2
    credential = r.get("servicePrincipalCredentialKeyId") or r.get("appId")
    return signin_event(r, str(credential)) if credential else None

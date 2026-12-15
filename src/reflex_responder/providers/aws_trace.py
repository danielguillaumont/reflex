"""AWS Trace and Children from CloudTrail ``LookupEvents``.

LookupEvents covers management events for the last 90 days in each region, filtered by access
key ID. Data events (S3 object reads, Lambda invokes) aren't in it; the report says so.
"""

from __future__ import annotations

import contextlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from reflex_responder.models import Child, Event, Result, SourceCoverage
from reflex_responder.providers.base import Ctx
from reflex_responder.sources.aws import DEFAULT_REGION, AwsSource
from reflex_responder.sources.base import CallError

RETENTION = timedelta(days=90)
MAX_EVENTS_PER_KEY = 20_000
DENIED_CODES = ("AccessDenied", "UnauthorizedOperation", "Client.UnauthorizedOperation")
# requestParameters keys that name what an event acted on, most specific first.
TARGET_KEYS = (
    "roleArn",
    "userName",
    "roleName",
    "policyArn",
    "secretId",
    "bucketName",
    "functionName",
    "name",
    "keyId",
    "instanceId",
    "groupName",
)
SESSION_OPS = {"AssumeRole", "GetSessionToken", "GetFederationToken"}


def parse_time(value: Any) -> datetime:
    t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _target(params: Any) -> str | None:
    if not isinstance(params, dict):
        return None
    for key in TARGET_KEYS:
        if params.get(key):
            return str(params[key])
    instances = params.get("instancesSet", {}).get("items") if "instancesSet" in params else None
    if instances:
        return ",".join(str(i.get("instanceId")) for i in instances)
    return None


def _result(raw: dict[str, Any]) -> Result:
    code = raw.get("errorCode")
    if not code:
        return Result.SUCCESS
    return Result.DENIED if str(code).endswith(DENIED_CODES) else Result.ERROR


# CloudTrail writes dates in responseElements without a time zone (UTC is implied by AWS's
# examples). AssumeRole's credentials.expiration has a comma after the year ("Jul 18, 2014,
# 4:07:39 PM"); IAM createDate fields don't ("Jul 19, 2023 9:25:09 PM"). Checked 2026-12-11:
# https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html
# TODO(verify): GetSessionToken has no documented example; assumed to match AssumeRole.
CLOUDTRAIL_DATE_FORMATS = ("%b %d, %Y, %I:%M:%S %p", "%b %d, %Y %I:%M:%S %p")


def _parse_expiry(value: Any) -> datetime:
    """Parse a CloudTrail response date: ISO time or either of AWS's 'Mon D, YYYY' forms."""
    text = str(value).strip()
    try:
        return parse_time(text)
    except ValueError:
        pass
    for fmt in CLOUDTRAIL_DATE_FORMATS:
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    raise ValueError("unrecognised CloudTrail date")


def is_caller_call(raw: dict[str, Any]) -> bool:
    """False for service-emitted records. Streaming calls (e.g. Bedrock ConverseStream) add an
    AwsServiceEvent completion record with the same eventName; only the AwsApiCall is the
    caller's action. https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html"""
    return raw.get("eventType") != "AwsServiceEvent"


@dataclass
class RawEvent:
    """An event as parsed from CloudTrail, kept long enough to find children."""

    event: Event
    name: str
    params: dict[str, Any]
    response: dict[str, Any]


def to_event(raw: dict[str, Any], region: str, key_id: str) -> RawEvent:
    source = str(raw.get("eventSource", "unknown")).split(".", 1)[0]
    name = str(raw.get("eventName", "Unknown"))
    params = raw.get("requestParameters") or {}
    event = Event(
        time=parse_time(raw["eventTime"]),
        source="cloudtrail",
        action=f"{source}:{name}",
        target=_target(params),
        result=_result(raw),
        ip=raw.get("sourceIPAddress"),
        user_agent=raw.get("userAgent"),
        region=raw.get("awsRegion", region),
        credential_id=key_id,
        principal=(raw.get("userIdentity") or {}).get("arn"),
        raw_ref=f"cloudtrail:{raw.get('awsRegion', region)}:{raw.get('eventID', '')}",
    )
    return RawEvent(event, name, params, raw.get("responseElements") or {})


@dataclass
class AwsTracer:
    hub: AwsSource
    acct: AwsSource
    account: str
    raw: list[RawEvent] = field(default_factory=list)
    children: list[Child] = field(default_factory=list)
    regions: list[str] = field(default_factory=list)
    expiry: dict[str, datetime] = field(default_factory=dict)

    def run(self, key_id: str, ctx: Ctx) -> list[Event]:
        self.regions = self._regions(ctx)
        start = max(ctx.window_start, ctx.now - RETENTION)
        if ctx.window_start < ctx.now - RETENTION:
            ctx.notes.append(
                "CloudTrail LookupEvents keeps 90 days. The window is longer, so the oldest "
                "part is unknown, not empty. A trail in S3 or a SIEM would cover it."
            )
        self._trail_note(ctx)
        events = self._trace_key(self.acct, key_id, start, ctx, label="the leaked key")
        self.children = self._find_children(ctx)
        # One hop: trace the credentials it created.
        for child in self.children:
            if child.kind not in {"access_key", "role_session", "session_token"}:
                continue
            source = self.acct
            if child.kind == "role_session" and child.detail:
                role_account = child.detail.split(":")[4] if child.detail.count(":") >= 5 else ""
                if role_account and role_account != self.account:
                    try:
                        source = self.hub.for_account(role_account)
                    except Exception as exc:
                        ctx.notes.append(
                            f"Session {child.id} is in account {role_account}, which Reflex "
                            f"can't enter ({type(exc).__name__}); it wasn't traced."
                        )
                        continue
            child_start = max(start, (child.created_at or start) - timedelta(minutes=1))
            events += self._trace_key(
                source, child.id, child_start, ctx, label=child.kind, covers_from=start
            )
            child.traced = True
        # Children found in the children's own activity (one hop of tracing, any depth of
        # discovery). Credentials found at the second hop are listed but not traced.
        traced = {c.id for c in self.children if c.traced}
        self.children = self._find_children(ctx)
        for c in self.children:
            c.traced = c.id in traced
            if not c.traced and c.kind in {"access_key", "role_session", "session_token"}:
                ctx.notes.append(
                    f"{c.kind} {c.id} was created by a child credential; trace it next."
                )
        seen: set[str] = set()
        unique: list[Event] = []
        for e in events:
            if e.raw_ref and e.raw_ref in seen:
                continue
            seen.add(e.raw_ref or "")
            unique.append(e)
        return unique

    # -- regions and coverage ------------------------------------------------------

    def _regions(self, ctx: Ctx) -> list[str]:
        try:
            out = self.acct.call("ec2", "DescribeRegions", region=DEFAULT_REGION)
            return sorted(str(r["RegionName"]) for r in out["Regions"])
        except CallError as exc:
            ctx.notes.append(
                f"Couldn't list regions ({exc.code}); traced {DEFAULT_REGION} only. Activity in "
                "other regions is unknown."
            )
            return [DEFAULT_REGION]

    def _trail_note(self, ctx: Ctx) -> None:
        try:
            trails = self.acct.call("cloudtrail", "DescribeTrails", region=DEFAULT_REGION)
        except CallError:
            return
        if not trails.get("trailList"):
            ctx.notes.append(
                "No CloudTrail trail is configured. Event history (90 days of management "
                "events) is all there is; data events such as S3 object reads aren't recorded."
            )
        else:
            ctx.notes.append(
                "LookupEvents returns management events only. If the trails log data events "
                "(S3 object reads, Lambda invokes), search them in S3 or your SIEM as well."
            )

    def _trace_key(
        self,
        source: AwsSource,
        key_id: str,
        start: datetime,
        ctx: Ctx,
        *,
        label: str,
        covers_from: datetime | None = None,
    ) -> list[Event]:
        """Trace one key from ``start``. ``covers_from`` is the start the coverage can claim:
        for a credential created during the incident, nothing before its creation exists."""
        events: list[Event] = []
        newest: datetime | None = None
        failed: list[str] = []
        for region in self.regions:
            try:
                for page in source.pages(
                    "cloudtrail",
                    "LookupEvents",
                    cursor="NextToken",
                    region=region,
                    LookupAttributes=[{"AttributeKey": "AccessKeyId", "AttributeValue": key_id}],
                    StartTime=start.isoformat(),
                    EndTime=ctx.now.isoformat(),
                    MaxResults=50,
                ):
                    for item in page.get("Events", []):
                        raw = json.loads(item["CloudTrailEvent"])
                        if not is_caller_call(raw):
                            continue
                        parsed = to_event(raw, region, key_id)
                        self.raw.append(parsed)
                        events.append(parsed.event)
                        newest = max(newest or parsed.event.time, parsed.event.time)
                    if len(events) >= MAX_EVENTS_PER_KEY:
                        ctx.notes.append(
                            f"Stopped at {MAX_EVENTS_PER_KEY} events for {label}; the trace "
                            "is incomplete."
                        )
                        break
            except CallError as exc:
                failed.append(f"{region} ({exc.code})")
        ctx.coverage.append(
            SourceCoverage(
                source=f"cloudtrail:LookupEvents ({label})",
                available=len(failed) < len(self.regions),
                retention_days=90,
                window_start=covers_from or start,
                window_end=ctx.now,
                newest_event=newest,
                reason=("Failed in " + ", ".join(failed)) if failed else None,
            )
        )
        return events

    # -- children -------------------------------------------------------------------

    def _find_children(self, ctx: Ctx) -> list[Child]:
        found: dict[tuple[str, str], Child] = {}
        for r in self.raw:
            if r.event.result is not Result.SUCCESS:
                continue
            for child in self._children_of(r):
                found.setdefault((child.kind, child.id), child)
        children = list(found.values())
        for r in self.raw:
            creds = r.response.get("credentials") if r.name in SESSION_OPS else None
            if isinstance(creds, dict) and creds.get("accessKeyId") and creds.get("expiration"):
                with contextlib.suppress(ValueError):
                    self.expiry[str(creds["accessKeyId"])] = _parse_expiry(creds["expiration"])
        for c in children:
            c.still_exists = self._still_exists(c, ctx)
        return children

    @staticmethod
    def _children_of(r: RawEvent) -> list[Child]:
        e, name, p, resp = r.event, r.name, r.params, r.response
        made = {"created_at": e.time, "created_by": e.action}
        out: list[Child] = []
        if name in SESSION_OPS:
            creds = resp.get("credentials") or {}
            if creds.get("accessKeyId"):
                kind = "role_session" if name == "AssumeRole" else "session_token"
                out.append(
                    Child(kind=kind, id=str(creds["accessKeyId"]), detail=p.get("roleArn"), **made)
                )
        elif name == "CreateAccessKey":
            # TODO(verify): AWS has no documented CloudTrail example for CreateAccessKey; field
            # names follow the API response (AccessKey.AccessKeyId, UserName) in camelCase.
            key = resp.get("accessKey") or {}
            if key.get("accessKeyId"):
                out.append(
                    Child(
                        kind="access_key",
                        id=str(key["accessKeyId"]),
                        detail=key.get("userName") or p.get("userName"),
                        **made,
                    )
                )
        elif name == "CreateUser":
            out.append(Child(kind="user", id=str(p.get("userName")), **made))
        elif name == "CreateLoginProfile":
            out.append(Child(kind="login_profile", id=str(p.get("userName")), **made))
        elif name == "CreateRole":
            out.append(Child(kind="role", id=str(p.get("roleName")), **made))
        elif name in {"CreatePolicy", "CreatePolicyVersion"}:
            arn = (resp.get("policy") or {}).get("arn") or p.get("policyArn")
            out.append(Child(kind="policy", id=str(arn), **made))
        elif name in {
            "AttachUserPolicy",
            "AttachRolePolicy",
            "AttachGroupPolicy",
            "PutUserPolicy",
            "PutRolePolicy",
            "PutGroupPolicy",
            "UpdateAssumeRolePolicy",
        }:
            who = p.get("userName") or p.get("roleName") or p.get("groupName")
            what = p.get("policyArn") or p.get("policyName") or "trust policy"
            out.append(Child(kind="policy_change", id=f"{who}: {what}", detail=name, **made))
        elif name in {"CreateKeyPair", "ImportKeyPair"}:
            out.append(Child(kind="key_pair", id=str(p.get("keyName")), **made))
        elif name == "RunInstances":
            items = (resp.get("instancesSet") or {}).get("items") or []
            out.extend(
                Child(kind="instance", id=str(i.get("instanceId")), detail=e.region, **made)
                for i in items
            )
        elif name.startswith("CreateFunction"):
            out.append(
                Child(kind="function", id=str(p.get("functionName")), detail=e.region, **made)
            )
        return out

    def _still_exists(self, c: Child, ctx: Ctx) -> bool | None:
        try:
            if c.kind == "access_key" and c.detail:
                keys = self.acct.call("iam", "ListAccessKeys", UserName=c.detail)
                return any(k["AccessKeyId"] == c.id for k in keys["AccessKeyMetadata"])
            if c.kind == "user":
                self.acct.call("iam", "GetUser", UserName=c.id)
                return True
            if c.kind == "role":
                self.acct.call("iam", "GetRole", RoleName=c.id)
                return True
        except CallError as exc:
            if exc.code == "NoSuchEntity":
                return False
            return None
        if c.kind in {"role_session", "session_token"} and c.id in self.expiry:
            # Sessions can't be listed; they live until they expire.
            return self.expiry[c.id] > ctx.now
        return None

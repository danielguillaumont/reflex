"""AWS source: live boto3 calls (guarded, ledgered, optionally recorded) or replay."""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from reflex_responder import __version__
from reflex_responder.ledger import Ledger
from reflex_responder.safety import check_aws_op, install_aws_guard
from reflex_responder.sources.base import CallError, Recorded, ResponseStore, call_key

DEFAULT_REGION = "us-east-1"
RESPONDER_ROLE = "ReflexReadOnly"
# Never recorded or digested with their values.
_SENSITIVE_RESPONSE_KEYS = {"Credentials"}


# CloudTrail can log session tokens and similar values inside responseElements.
_SCRUB_KEYS = {"sessiontoken", "secretaccesskey", "password", "privatekeymaterial", "keymaterial"}
# CloudTrail LookupEvents allows 2 requests per second per account per region.
LOOKUP_INTERVAL = 0.5


def _scrub(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: ("[REDACTED]" if k.lower() in _SCRUB_KEYS else _scrub(v)) for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_scrub(v) for v in obj]
    return obj


def scrub_lookup_events(response: Any) -> Any:
    """Redact secrets CloudTrail logged inside each event before anything keeps it."""
    for event in response.get("Events", []):
        raw = event.get("CloudTrailEvent")
        if isinstance(raw, str):
            event["CloudTrailEvent"] = json.dumps(_scrub(json.loads(raw)), sort_keys=True)
    return response


def responder_user_agent(case_id: str) -> str:
    return f"reflex/{__version__} case/{case_id}"


def _jsonable(obj: Any) -> Any:
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {
            k: ("[REDACTED]" if k in _SENSITIVE_RESPONSE_KEYS else _jsonable(v))
            for k, v in obj.items()
            if k != "ResponseMetadata"
        }
    if isinstance(obj, list):
        return [_jsonable(v) for v in obj]
    return obj


@dataclass
class AwsSource:
    """One AWS account context. ``for_account`` gives the context for another account."""

    case_id: str
    ledger: Ledger | None = None
    account: str | None = None  # None means the responder's own (hub) account
    replay: ResponseStore | None = None
    record: ResponseStore | None = None
    profile: str | None = None
    role_name: str = RESPONDER_ROLE
    _session: Any = None
    _clients: dict[tuple[str, str], Any] = field(default_factory=dict)
    _last_lookup: dict[str, float] = field(default_factory=dict)

    @property
    def mode(self) -> str:
        return "replay" if self.replay is not None else "live"

    # -- contexts ---------------------------------------------------------------

    def hub_account(self) -> str:
        return str(self.call("sts", "GetCallerIdentity")["Account"])

    def for_account(self, account: str) -> AwsSource:
        """A source acting in ``account`` through the responder role."""
        child = AwsSource(
            case_id=self.case_id,
            ledger=self.ledger,
            account=account,
            replay=self.replay,
            record=self.record,
            profile=self.profile,
            role_name=self.role_name,
        )
        if self.replay is None:
            if self.account is None and account == self.hub_account():
                child._session = self._live_session()
            else:
                arn = f"arn:aws:iam::{account}:role/{self.role_name}"
                creds = self._assume(arn)
                import boto3

                child._session = boto3.session.Session(
                    aws_access_key_id=creds["AccessKeyId"],
                    aws_secret_access_key=creds["SecretAccessKey"],
                    aws_session_token=creds["SessionToken"],
                )
        return child

    # -- calls ------------------------------------------------------------------

    def call(self, service: str, op: str, *, region: str | None = None, **params: Any) -> Any:
        check_aws_op(service, op)
        region = region or DEFAULT_REGION
        key = call_key("aws", self.account, region, service, op, params)
        if self.replay is not None:
            rec = self.replay.find(key)
            self._log(service, op, params, rec.response, rec.error)
            if rec.error:
                raise CallError(rec.error.get("Code", "Error"), rec.error.get("Message", ""))
            return rec.response
        return self._live_call(service, op, region, params)

    def pages(
        self,
        service: str,
        op: str,
        *,
        cursor: str = "Marker",
        region: str | None = None,
        **params: Any,
    ) -> Iterator[Any]:
        """Follow a paginated API whose cursor field has the same name in and out
        (``Marker`` for IAM, ``NextToken`` for CloudTrail)."""
        position: str | None = None
        while True:
            page_params = dict(params)
            if position:
                page_params[cursor] = position
            page = self.call(service, op, region=region, **page_params)
            yield page
            position = page.get(cursor)
            if not position or (cursor == "Marker" and not page.get("IsTruncated")):
                return

    # -- internals --------------------------------------------------------------

    def _log(self, service: str, op: str, params: Any, response: Any, error: Any) -> None:
        if self.ledger is not None:
            self.ledger.append(
                op,
                service=f"aws:{service}",
                params={"account": self.account, **params},
                response=error or response,
                status="error" if error else "ok",
                mode=self.mode,
            )

    def _live_session(self) -> Any:
        if self._session is None:
            import boto3

            self._session = boto3.session.Session(profile_name=self.profile)
        return self._session

    def _client(self, service: str, region: str) -> Any:
        if (service, region) not in self._clients:
            from botocore.config import Config

            cfg = Config(
                user_agent_extra=responder_user_agent(self.case_id),
                retries={"mode": "adaptive", "max_attempts": 10},
            )
            client = self._live_session().client(service, region_name=region, config=cfg)
            self._clients[(service, region)] = install_aws_guard(client)
        return self._clients[(service, region)]

    def _live_call(self, service: str, op: str, region: str, params: dict[str, Any]) -> Any:
        from botocore import xform_name
        from botocore.exceptions import ClientError

        client = self._client(service, region)
        method = getattr(client, xform_name(op))
        error: dict[str, str] | None = None
        response: Any = None
        if (service, op) == ("cloudtrail", "LookupEvents"):
            wait = LOOKUP_INTERVAL - (time.monotonic() - self._last_lookup.get(region, 0.0))
            if wait > 0:
                time.sleep(wait)
            self._last_lookup[region] = time.monotonic()
        try:
            response = _jsonable(method(**params))
            if (service, op) == ("cloudtrail", "LookupEvents"):
                response = scrub_lookup_events(response)
        except ClientError as exc:
            err = exc.response.get("Error", {})
            error = {"Code": str(err.get("Code", "Error")), "Message": str(err.get("Message", ""))}
        if self.record is not None:
            self.record.add(
                Recorded("aws", self.account, region, service, op, params, response, error)
            )
        self._log(service, op, params, response, error)
        if error:
            raise CallError(error["Code"], error["Message"])
        return response

    def _assume(self, role_arn: str) -> dict[str, str]:
        if not role_arn.endswith(f":role/{self.role_name}"):
            raise ValueError(f"Reflex only assumes its own responder role ({self.role_name}).")
        from botocore.config import Config

        cfg = Config(user_agent_extra=responder_user_agent(self.case_id))
        sts = install_aws_guard(self._live_session().client("sts", config=cfg))
        out = sts.assume_role(RoleArn=role_arn, RoleSessionName=f"reflex-{self.case_id}")
        self._log("sts", "AssumeRole", {"RoleArn": role_arn}, {"assumed": role_arn}, None)
        return dict(out["Credentials"])

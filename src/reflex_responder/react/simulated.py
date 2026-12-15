"""In-memory IAM and Graph for the race (BUILD_PLAN 21.1). They live here because only React and
``safety.py`` may touch the containment allowlist (ADR-0004): every call is checked against it
before anything changes, as a live call would be. Their transport is memory: nothing is sent.
They change the race's world, after its propagation delay."""

from __future__ import annotations

import json
from datetime import datetime
from typing import TYPE_CHECKING, Any

import httpx
from botocore.exceptions import ClientError

from reflex_responder.react.entra import contain_client, sp_url
from reflex_responder.safety import check_aws_contain_op

if TYPE_CHECKING:
    from reflex_responder.race.world import World

ACCOUNT = "111111111111"
TENANT = "00000000-0000-4000-8000-0000000000a0"


class SimulatedIam:
    """IAM in the race's one account. The same boto3 method names the executors use."""

    def __init__(self, world: World) -> None:
        self.world = world

    def iam(self, account: str) -> SimulatedIam:
        if account != ACCOUNT:
            raise ValueError(f"a call to account {account}, outside the race")
        return self

    def _call(self, op: str, params: dict[str, Any], *, write: bool = False) -> datetime:
        check_aws_contain_op("iam", op, params)  # raises before anything happens
        self.world.calls.append(f"iam:{op}")
        if write:
            logged = {k: v for k, v in params.items() if k != "PolicyDocument"}
            self.world.log_reflex("iam", op, logged)
        return self.world.now + self.world.propagation

    @staticmethod
    def _missing(op: str) -> ClientError:
        return ClientError({"Error": {"Code": "NoSuchEntity", "Message": "race"}}, op)

    @staticmethod
    def _latest(history: list[tuple[datetime, Any]]) -> Any:
        return history[-1][1] if history else None

    def list_access_keys(self, **p: Any) -> dict[str, Any]:
        self._call("ListAccessKeys", p)
        w = self.world
        rows = [
            {"AccessKeyId": k, "Status": w.key_status[k][-1][1]}
            for k, user in w.key_user.items()
            if user == p["UserName"] and w.key_created[k] <= w.now
        ]
        return {"AccessKeyMetadata": rows}

    def update_access_key(self, **p: Any) -> dict[str, Any]:
        at = self._call("UpdateAccessKey", p, write=True)
        if self.world.key_user.get(p["AccessKeyId"]) != p["UserName"]:
            raise self._missing("UpdateAccessKey")
        self.world.key_status[p["AccessKeyId"]].append((at, p["Status"]))
        return {}

    def get_user_policy(self, **p: Any) -> dict[str, Any]:
        self._call("GetUserPolicy", p)
        doc = self._latest(self.world.user_policies.get((p["UserName"], p["PolicyName"]), []))
        if doc is None:
            raise self._missing("GetUserPolicy")
        return {"PolicyDocument": doc}

    def put_user_policy(self, **p: Any) -> dict[str, Any]:
        at = self._call("PutUserPolicy", p, write=True)
        key = (p["UserName"], p["PolicyName"])
        self.world.user_policies.setdefault(key, []).append((at, json.loads(p["PolicyDocument"])))
        return {}

    def delete_user_policy(self, **p: Any) -> dict[str, Any]:
        at = self._call("DeleteUserPolicy", p, write=True)
        self.world.user_policies.setdefault((p["UserName"], p["PolicyName"]), []).append((at, None))
        return {}

    def get_role_policy(self, **p: Any) -> dict[str, Any]:
        self._call("GetRolePolicy", p)
        doc = self._latest(self.world.role_policies.get((p["RoleName"], p["PolicyName"]), []))
        if doc is None:
            raise self._missing("GetRolePolicy")
        return {"PolicyDocument": doc}

    def put_role_policy(self, **p: Any) -> dict[str, Any]:
        at = self._call("PutRolePolicy", p, write=True)
        key = (p["RoleName"], p["PolicyName"])
        self.world.role_policies.setdefault(key, []).append((at, json.loads(p["PolicyDocument"])))
        return {}

    def delete_role_policy(self, **p: Any) -> dict[str, Any]:
        at = self._call("DeleteRolePolicy", p, write=True)
        self.world.role_policies.setdefault((p["RoleName"], p["PolicyName"]), []).append((at, None))
        return {}


class SimulatedGraph:
    """Service principals in the race's one tenant, behind React's real guarded Graph client.
    Its transport is in-memory: nothing is sent anywhere."""

    def __init__(self, world: World) -> None:
        self.world = world
        self.client = contain_client(lambda: "race-token", httpx.MockTransport(self._handle))

    def graph(self, tenant: str) -> httpx.Client:
        if tenant != TENANT:
            raise ValueError(f"a call to tenant {tenant}, outside the race")
        return self.client

    def _handle(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url.copy_with(query=None))
        apps = [a for a in self.world.sp_enabled if sp_url(a) == url]
        if len(apps) != 1:
            return httpx.Response(404, json={"error": {"code": "Request_ResourceNotFound"}})
        [app] = apps
        self.world.calls.append(f"graph:{request.method} servicePrincipals")
        history = self.world.sp_enabled[app]
        if request.method == "GET":
            return httpx.Response(200, json={"id": "sp", "accountEnabled": history[-1][1]})
        enabled = bool(json.loads(request.content)["accountEnabled"])
        history.append((self.world.now + self.world.propagation, enabled))
        return httpx.Response(204)

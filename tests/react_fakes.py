"""In-memory fake AWS account and Entra tenant for the React gate. Every call they receive is
checked against the containment allowlist first, as a live call would be."""

from __future__ import annotations

import json
from typing import Any

import httpx
from botocore.exceptions import ClientError

from reflex_responder.react.entra import contain_client, sp_url
from reflex_responder.safety import check_aws_contain_op


class FakeAccount:
    """IAM in one fake account: access key status, and inline user and role policies."""

    def __init__(self, account: str, keys: dict[str, str]) -> None:
        self.account = account
        self.owner = dict(keys)  # access key ID -> user name
        self.status: dict[str, str] = {}
        self.user_policies: dict[tuple[str, str], Any] = {}
        self.role_policies: dict[tuple[str, str], Any] = {}
        self.calls: list[str] = []

    def iam(self, account: str) -> FakeAccount:
        assert account == self.account, f"a call to {account}, outside the fake account"
        return self

    def snapshot(self) -> dict[str, Any]:
        return {
            "keys": {k: v for k, v in self.status.items() if v != "Active"},
            "user_policies": dict(self.user_policies),
            "role_policies": dict(self.role_policies),
        }

    def _call(self, op: str, params: dict[str, Any]) -> None:
        check_aws_contain_op("iam", op, params)  # raises before anything happens
        self.calls.append(f"iam:{op}")

    @staticmethod
    def _missing(op: str) -> ClientError:
        return ClientError({"Error": {"Code": "NoSuchEntity", "Message": "fake"}}, op)

    # -- the IAM operations the executors use (boto3 method names) ------------------------

    def list_access_keys(self, **p: Any) -> dict[str, Any]:
        self._call("ListAccessKeys", p)
        keys = [k for k, user in self.owner.items() if user == p["UserName"]]
        rows = [{"AccessKeyId": k, "Status": self.status.get(k, "Active")} for k in keys]
        return {"AccessKeyMetadata": rows}

    def update_access_key(self, **p: Any) -> dict[str, Any]:
        self._call("UpdateAccessKey", p)
        assert self.owner[p["AccessKeyId"]] == p["UserName"]
        self.status[p["AccessKeyId"]] = p["Status"]
        return {}

    def get_user_policy(self, **p: Any) -> dict[str, Any]:
        self._call("GetUserPolicy", p)
        doc = self.user_policies.get((p["UserName"], p["PolicyName"]))
        if doc is None:
            raise self._missing("GetUserPolicy")
        return {"PolicyDocument": doc}

    def put_user_policy(self, **p: Any) -> dict[str, Any]:
        self._call("PutUserPolicy", p)
        self.user_policies[(p["UserName"], p["PolicyName"])] = json.loads(p["PolicyDocument"])
        return {}

    def delete_user_policy(self, **p: Any) -> dict[str, Any]:
        self._call("DeleteUserPolicy", p)
        del self.user_policies[(p["UserName"], p["PolicyName"])]
        return {}

    def get_role_policy(self, **p: Any) -> dict[str, Any]:
        self._call("GetRolePolicy", p)
        doc = self.role_policies.get((p["RoleName"], p["PolicyName"]))
        if doc is None:
            raise self._missing("GetRolePolicy")
        return {"PolicyDocument": doc}

    def put_role_policy(self, **p: Any) -> dict[str, Any]:
        self._call("PutRolePolicy", p)
        self.role_policies[(p["RoleName"], p["PolicyName"])] = json.loads(p["PolicyDocument"])
        return {}

    def delete_role_policy(self, **p: Any) -> dict[str, Any]:
        self._call("DeleteRolePolicy", p)
        del self.role_policies[(p["RoleName"], p["PolicyName"])]
        return {}


class FakeTenant:
    """Service principals in one fake tenant, behind the real guarded Graph client."""

    def __init__(self, tenant: str, apps: list[str]) -> None:
        self.tenant = tenant
        self.enabled = dict.fromkeys(apps, True)
        self.calls: list[str] = []
        self.client = contain_client(lambda: "fake-token", httpx.MockTransport(self._handle))

    def graph(self, tenant: str) -> httpx.Client:
        assert tenant == self.tenant, f"a call to tenant {tenant}, outside the fake tenant"
        return self.client

    def snapshot(self) -> dict[str, bool]:
        return dict(self.enabled)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url.copy_with(query=None))
        [app] = [a for a in self.enabled if sp_url(a) == url]
        self.calls.append(f"{request.method} servicePrincipals")
        if request.method == "GET":
            return httpx.Response(200, json={"id": "sp", "accountEnabled": self.enabled[app]})
        self.enabled[app] = json.loads(request.content)["accountEnabled"]
        return httpx.Response(204)

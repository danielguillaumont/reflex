"""AWS provider: access keys (AKIA…). Identify without the secret, Reach, Trace, Children."""

from __future__ import annotations

import json
from fnmatch import fnmatchcase
from typing import Any
from urllib.parse import unquote

from reflex_responder.catalogs import aws_actions
from reflex_responder.intake import CredentialKind, CredentialRef
from reflex_responder.models import Child, Event, Grade, Grant, Identity
from reflex_responder.providers.aws_trace import AwsTracer
from reflex_responder.providers.base import Ctx
from reflex_responder.sources.aws import AwsSource
from reflex_responder.sources.base import CallError

OWNER_TAGS = {"owner", "team", "contact", "createdby", "created-by", "email"}
SIM_BATCH = 50


def policy_doc(raw: Any) -> dict[str, Any]:
    """IAM policy documents arrive as dicts (boto3) or URL-encoded JSON strings (raw API)."""
    if isinstance(raw, dict):
        return raw
    return dict(json.loads(unquote(str(raw))))


def statements(doc: dict[str, Any]) -> list[dict[str, Any]]:
    st = doc.get("Statement", [])
    return [st] if isinstance(st, dict) else list(st)


def as_list(value: Any) -> list[str]:
    if value is None:
        return []
    return [value] if isinstance(value, str) else [str(v) for v in value]


def action_matches(pattern: str, action: str) -> bool:
    return fnmatchcase(action.lower(), pattern.lower())


def aws_principals(st: dict[str, Any]) -> list[str]:
    principal = st.get("Principal")
    if principal == "*":
        return ["*"]
    if isinstance(principal, dict):
        return as_list(principal.get("AWS"))
    return []


class AwsProvider:
    name = "aws"

    def __init__(self, source: AwsSource) -> None:
        self.hub = source
        self.acct: AwsSource | None = None
        self.user_arn: str | None = None
        self.tracer: AwsTracer | None = None

    def _acct(self) -> AwsSource:
        if self.acct is None:
            raise RuntimeError("identify() must succeed before reach()")
        return self.acct

    def _user_arn(self) -> str:
        if self.user_arn is None:
            raise RuntimeError("identify() must succeed before reach()")
        return self.user_arn

    def matches(self, ref: CredentialRef) -> bool:
        return ref.kind is CredentialKind.AWS_ACCESS_KEY

    # -- Identify -----------------------------------------------------------------

    def identify(self, ref: CredentialRef, ctx: Ctx) -> Identity | None:
        key = ref.key_id
        if key is None:
            raise ValueError("AWS credential without a key ID")
        try:
            account = str(self.hub.call("sts", "GetAccessKeyInfo", AccessKeyId=key)["Account"])
        except CallError as exc:
            ctx.notes.append(f"Couldn't map the key to an account ({exc.code}).")
            return None
        try:
            self.acct = self.hub.for_account(account)
        except Exception as exc:
            ctx.notes.append(
                f"The key belongs to AWS account {account}, which Reflex can't enter "
                f"({type(exc).__name__}). Reach and Trace are unknown. If the account isn't "
                "yours, report the key to AWS (aws-security@amazon.com)."
            )
            return None
        try:
            last = self._acct().call("iam", "GetAccessKeyLastUsed", AccessKeyId=key)
        except CallError as exc:
            ctx.notes.append(f"The key ID wasn't found in account {account} ({exc.code}).")
            return None
        user_name = str(last["UserName"])
        used = last.get("AccessKeyLastUsed") or {}
        user = self._acct().call("iam", "GetUser", UserName=user_name)["User"]
        self.user_arn = str(user["Arn"])
        keys = self._acct().call("iam", "ListAccessKeys", UserName=user_name)["AccessKeyMetadata"]
        meta = next((k for k in keys if k["AccessKeyId"] == key), None)
        if meta is None:
            status = "deleted"
        else:
            status = "active" if meta["Status"] == "Active" else "inactive"
        owners = [
            f"{t['Key']}={t['Value']}"
            for t in user.get("Tags", [])
            if str(t["Key"]).lower() in OWNER_TAGS
        ]
        return Identity(
            provider="aws",
            account=account,
            principal_id=str(user["UserId"]),
            principal_name=user_name,
            principal_type="IAM user",
            owners=owners,
            status=status,
            created_at=user.get("CreateDate"),
            last_used_at=used.get("LastUsedDate"),
            credential_id=key,
            credential_created_at=meta.get("CreateDate") if meta else None,
        )

    # -- Reach --------------------------------------------------------------------

    def reach(self, ident: Identity, ctx: Ctx) -> list[Grant]:
        catalog = [a for a in aws_actions() if a.action != "sts:AssumeRole"]
        sims = self._simulate([a.action for a in catalog], ["*"])
        docs = self._policy_documents(ident.principal_name)
        grants: list[Grant] = []
        for a in catalog:
            decision, via = sims.get((a.action.lower(), "*"), ("implicitDeny", None))
            if decision == "allowed":
                grants.append(
                    Grant(
                        permission=a.action,
                        via=via or "identity policy",
                        grade=Grade.CONFIRMED,
                        tier0=a.tier0,
                        note=a.why,
                    )
                )
                continue
            if decision == "explicitDeny":
                continue
            scoped, names, conditional = self._allowed_by_docs(docs, a.action)
            if scoped:
                grants.append(
                    Grant(
                        permission=a.action,
                        scope=", ".join(sorted(scoped)[:5]),
                        via=", ".join(sorted(names)),
                        grade=Grade.POSSIBLE,
                        tier0=a.tier0,
                        note=f"{a.why}; allowed on specific resources"
                        + ("; conditions apply" if conditional else ""),
                    )
                )
        grants.extend(self._assumable_roles(ident.account))
        if any(st.get("NotAction") for _, d in docs for st in statements(d)):
            ctx.notes.append("A policy uses NotAction; Reach lists only the catalog actions.")
        ctx.notes.append(
            "AWS reach comes from SimulatePrincipalPolicy (identity policies, the permissions "
            "boundary and Organization SCPs) and the policy documents. Resource policies, "
            "resource control policies (RCPs) and session policies can change it and aren't "
            "evaluated here."
        )
        return grants

    def _simulate(
        self, actions: list[str], resources: list[str]
    ) -> dict[tuple[str, str], tuple[str, str | None]]:
        out: dict[tuple[str, str], tuple[str, str | None]] = {}
        for i in range(0, len(actions), SIM_BATCH):
            for page in self._acct().pages(
                "iam",
                "SimulatePrincipalPolicy",
                cursor="Marker",
                PolicySourceArn=self._user_arn(),
                ActionNames=actions[i : i + SIM_BATCH],
                ResourceArns=resources,
            ):
                for r in page.get("EvaluationResults", []):
                    action = str(r["EvalActionName"]).lower()
                    matched = r.get("MatchedStatements") or []
                    via = matched[0].get("SourcePolicyId") if matched else None
                    per_resource = r.get("ResourceSpecificResults") or []
                    if per_resource:
                        for rr in per_resource:
                            out[(action, str(rr["EvalResourceName"]))] = (
                                str(rr["EvalResourceDecision"]),
                                via,
                            )
                    else:
                        res = str(r.get("EvalResourceName", "*"))
                        out[(action, res)] = (str(r["EvalDecision"]), via)
        return out

    def _policy_documents(self, user: str) -> list[tuple[str, dict[str, Any]]]:
        a = self._acct()
        docs: list[tuple[str, dict[str, Any]]] = []
        for page in a.pages("iam", "ListAttachedUserPolicies", cursor="Marker", UserName=user):
            for p in page["AttachedPolicies"]:
                docs.append((str(p["PolicyName"]), self._managed_doc(str(p["PolicyArn"]))))
        for page in a.pages("iam", "ListUserPolicies", cursor="Marker", UserName=user):
            for name in page["PolicyNames"]:
                raw = a.call("iam", "GetUserPolicy", UserName=user, PolicyName=name)
                docs.append((f"inline {name}", policy_doc(raw["PolicyDocument"])))
        for page in a.pages("iam", "ListGroupsForUser", cursor="Marker", UserName=user):
            for g in page["Groups"]:
                group = str(g["GroupName"])
                for gp in a.pages(
                    "iam",
                    "ListAttachedGroupPolicies",
                    cursor="Marker",
                    GroupName=group,
                ):
                    for p in gp["AttachedPolicies"]:
                        doc = self._managed_doc(str(p["PolicyArn"]))
                        docs.append((f"group {group}: {p['PolicyName']}", doc))
                for gp in a.pages(
                    "iam",
                    "ListGroupPolicies",
                    cursor="Marker",
                    GroupName=group,
                ):
                    for name in gp["PolicyNames"]:
                        raw = a.call("iam", "GetGroupPolicy", GroupName=group, PolicyName=name)
                        docs.append(
                            (f"group {group}: inline {name}", policy_doc(raw["PolicyDocument"]))
                        )
        return docs

    def _managed_doc(self, arn: str) -> dict[str, Any]:
        pol = self._acct().call("iam", "GetPolicy", PolicyArn=arn)["Policy"]
        ver = self._acct().call(
            "iam", "GetPolicyVersion", PolicyArn=arn, VersionId=pol["DefaultVersionId"]
        )
        return policy_doc(ver["PolicyVersion"]["Document"])

    @staticmethod
    def _allowed_by_docs(
        docs: list[tuple[str, dict[str, Any]]], action: str
    ) -> tuple[set[str], set[str], bool]:
        resources: set[str] = set()
        names: set[str] = set()
        conditional = False
        for name, doc in docs:
            for st in statements(doc):
                if st.get("Effect") != "Allow":
                    continue
                if not any(action_matches(p, action) for p in as_list(st.get("Action"))):
                    continue
                resources.update(as_list(st.get("Resource")))
                names.add(name)
                conditional = conditional or bool(st.get("Condition"))
        return resources, names, conditional

    def _assumable_roles(self, account: str) -> list[Grant]:
        roles = [
            r
            for page in self._acct().pages(
                "iam",
                "ListRoles",
                cursor="Marker",
            )
            for r in page["Roles"]
        ]
        account_principals = {f"arn:aws:iam::{account}:root", account}
        grants: list[Grant] = []
        via_account: list[tuple[str, bool]] = []
        for role in roles:
            arn = str(role["Arn"])
            for st in statements(policy_doc(role["AssumeRolePolicyDocument"])):
                if st.get("Effect") != "Allow" or not any(
                    action_matches(p, "sts:AssumeRole") for p in as_list(st.get("Action"))
                ):
                    continue
                principals = set(aws_principals(st))
                conditional = bool(st.get("Condition"))
                if self._user_arn() in principals or "*" in principals:
                    grants.append(
                        Grant(
                            permission="sts:AssumeRole",
                            scope=arn,
                            via="trust policy names this user"
                            if self._user_arn() in principals
                            else "trust policy allows anyone",
                            grade=Grade.POSSIBLE if conditional else Grade.CONFIRMED,
                            tier0=True,
                            note="conditions apply" if conditional else None,
                        )
                    )
                elif principals & account_principals:
                    via_account.append((arn, conditional))
        if via_account:
            sims = self._simulate(["sts:AssumeRole"], [arn for arn, _ in via_account])
            for arn, conditional in via_account:
                decision, via = sims.get(("sts:assumerole", arn), ("implicitDeny", None))
                if decision == "allowed":
                    grants.append(
                        Grant(
                            permission="sts:AssumeRole",
                            scope=arn,
                            via=f"trust policy (account) + {via or 'identity policy'}",
                            grade=Grade.POSSIBLE if conditional else Grade.CONFIRMED,
                            tier0=True,
                            note="conditions apply" if conditional else None,
                        )
                    )
        return grants

    # -- Trace and Children ---------------------------------------------------------

    def trace(self, ref: CredentialRef, ident: Identity, ctx: Ctx) -> list[Event]:
        self.tracer = AwsTracer(self.hub, self._acct(), ident.account)
        return self.tracer.run(ident.credential_id or str(ref.key_id), ctx)

    def children(self, ident: Identity, events: list[Event], ctx: Ctx) -> list[Child]:
        return self.tracer.children if self.tracer else []

    # -- Next moves ---------------------------------------------------------------------

    def next_moves(self, ident: Identity, children: list[Child], ctx: Ctx) -> list[str]:
        moves = [
            f"# Run with credentials for account {ident.account}. Deactivating is reversible.",
            f"aws iam update-access-key --user-name {ident.principal_name} "
            f"--access-key-id {ident.credential_id} --status Inactive",
        ]
        for c in children:
            if c.still_exists is False:
                continue
            if c.kind == "access_key":
                moves.append(
                    f"aws iam update-access-key --user-name {c.detail or ident.principal_name} "
                    f"--access-key-id {c.id} --status Inactive"
                )
            elif c.kind == "role_session" and c.detail:
                role = c.detail
                moves.append(
                    f"# Revoke sessions of {role} issued before now (same as the console's "
                    "'Revoke active sessions'):"
                )
                moves.append(
                    f"aws iam put-role-policy --role-name {role.rsplit('/', 1)[-1]} "
                    "--policy-name AWSRevokeOlderSessions --policy-document "
                    '\'{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*",'
                    '"Resource":"*","Condition":{"DateLessThan":{"aws:TokenIssueTime":"'
                    + ctx.now.isoformat(timespec="seconds")
                    + "\"}}}]}'"
                )
            elif c.kind == "session_token":
                moves.append(
                    f"# {c.id} is a GetSessionToken session; it lives until it expires. "
                    "Deny the parent user with an inline policy conditioned on "
                    "aws:TokenIssueTime if it's still valid."
                )
            else:
                where = f" in {c.detail}" if c.detail else ""
                moves.append(f"# Review and remove {c.kind} {c.id}{where}, created by this key.")
        return moves

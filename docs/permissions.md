# Responder permissions

Reflex runs with its own least-privilege identity. Everything here is read-only. The
allowlists in `src/reflex_responder/safety.py` mirror these lists exactly; CI tests fail if a
write operation is ever allowed.

## AWS

Create a role named `ReflexReadOnly` in every member account, trusted by the account where
Reflex runs (your security or hub account). In the hub account, give the responder the same
permissions plus `sts:AssumeRole` on `arn:aws:iam::*:role/ReflexReadOnly`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReflexReadOnly",
      "Effect": "Allow",
      "Action": [
        "sts:GetAccessKeyInfo",
        "sts:GetCallerIdentity",
        "iam:GetAccessKeyLastUsed",
        "iam:ListAccessKeys",
        "iam:GetUser",
        "iam:ListUsers",
        "iam:ListAttachedUserPolicies",
        "iam:ListUserPolicies",
        "iam:GetUserPolicy",
        "iam:ListGroupsForUser",
        "iam:ListAttachedGroupPolicies",
        "iam:ListGroupPolicies",
        "iam:GetGroupPolicy",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "iam:ListRoles",
        "iam:GetRole",
        "iam:SimulatePrincipalPolicy",
        "cloudtrail:LookupEvents",
        "cloudtrail:DescribeTrails",
        "ec2:DescribeRegions"
      ],
      "Resource": "*"
    }
  ]
}
```

| Operation | Why Reflex needs it |
|---|---|
| `sts:GetAccessKeyInfo` | Map a key ID to its account without using the secret |
| `sts:GetCallerIdentity` | Know which account the responder itself is in |
| `sts:AssumeRole` | Enter member accounts, only into `ReflexReadOnly` (enforced in code) |
| `iam:GetAccessKeyLastUsed` | Find the user that owns a key, and when it was last used |
| `iam:GetUser`, `iam:ListAccessKeys` | Key status, creation date, owner tags |
| `iam:List*Policies`, `iam:Get*Policy`, `iam:GetPolicyVersion`, `iam:ListGroupsForUser` | Read policy documents for resource-scoped grants |
| `iam:SimulatePrincipalPolicy` | Evaluate what the user can actually do |
| `iam:ListRoles`, `iam:GetRole` | Find roles the user can assume |
| `cloudtrail:LookupEvents`, `cloudtrail:DescribeTrails`, `ec2:DescribeRegions` | Trace (M4) |

**Limits:** `SimulatePrincipalPolicy` evaluates identity policies, the permissions boundary
and Organization SCPs (it doesn't say which SCP statement matched). It doesn't fetch resource
policies, doesn't support RCPs, and doesn't evaluate session policies, so those can still
change the answer. Reflex grades what it can't evaluate as Possible.

## Entra ID

Register an app `reflex-responder` with **certificate** authentication (never a client
secret), or run Reflex as yourself with `az login`. Reflex uses `DefaultAzureCredential`, so
any of the usual sign-in methods work. Pass the tenant with `--entra-tenant`.

| Permission | Type | Why |
|---|---|---|
| `Application.Read.All` | Graph application | Find the app by its secret's hint; owners |
| `Directory.Read.All` | Graph application | Service principals, owned objects, app roles of resource apps |
| `RoleManagement.Read.Directory` | Graph application | Directory role assignments and eligibility |
| `AuditLog.Read.All` | Graph application | Service principal sign-ins and directory audits (needs Entra P1 or P2) |
| Reader | Azure RBAC, management group scope | Resource Graph (role assignments, Key Vault access policies) and the Activity Log |
| Log Analytics Reader | Azure RBAC, on the workspace (optional) | `AADServicePrincipalSignInLogs` with `--workspace`, matched on the exact secret |

Reflex sends only GET requests to Graph and ARM, plus POSTs to the Resource Graph and Log
Analytics query endpoints, which can't change anything (`sources/http.py`, tested).

**Limits:** sign-in and audit logs are kept 30 days with P1 or P2 (7 on Free), so older activity is
shown as a gap. Graph sign-ins may not name the exact secret; when they don't, the report says
the sign-ins are for the whole app. A workspace with `--workspace` gives exact matching.

## GitHub

Reflex's own token goes in `REFLEX_GITHUB_TOKEN` (or `GITHUB_TOKEN`). Use an **org owner's**
token with `read:audit_log` and `read:org`. Pass the org with `--github-org`.

| Call | Needs | Why |
|---|---|---|
| `GET /orgs/{org}/audit-log?phrase=hashed_token:"…"` | GitHub Enterprise Cloud, org owner, `read:audit_log` | Find the token's owner and everything it did, without the token |
| `GET /orgs/{org}/memberships/{user}` | `read:org` | The owner's org role, which caps what the token can do |
| `GET /orgs/{org}/personal-access-tokens` (and `/repositories`) | Org owner, fine-grained token policy enabled | A fine-grained token's permissions, repositories and expiry |
| `GET /user` **with the leaked token** | `--probe` only | Owner, classic scopes (`X-OAuth-Scopes`) and expiry |

The probe is opt-in because it uses the leaked token. It talks only to `api.github.com`, is
written to the ledger, and carries Reflex's user agent, so it's kept out of the suspect
timeline.

**Limits:** without Enterprise Cloud there's no audit log API, so Trace is **Unknown** and the
report says so; `--probe` still gives Identify and Reach. Audit log search never returns Git
events (clone, fetch, push), so those always show as a gap.

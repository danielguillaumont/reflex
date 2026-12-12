# Responder permissions

Reflex runs with its own least-privilege identity. Everything below is read-only, except the
separate containment identity in [Containment (v0.4)](#containment-v04). The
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
| `GET /orgs/{org}/personal-access-tokens` (and `/repositories`) | A **GitHub App** installed on the org: GitHub's docs say only GitHub Apps can use this endpoint. With an org owner's token, Reflex gets an error and says so in the report. | A fine-grained token's permissions, repositories and expiry |
| `GET /user` **with the leaked token** | `--probe` only | Owner, classic scopes (`X-OAuth-Scopes`) and expiry |

The probe is opt-in because it uses the leaked token. It talks only to `api.github.com`, is
written to the ledger, and carries Reflex's user agent, so it's kept out of the suspect
timeline.

**Limits:** without Enterprise Cloud there's no audit log API, so Trace is **Unknown** and the
report says so; `--probe` still gives Identify and Reach. Audit log search never returns Git
events (clone, fetch, push), so those always show as a gap.

## Containment (v0.4)

v0.4 React carries out Tier 1 containment actions. They run under a **separate** identity,
never under `ReflexReadOnly`, and only from `reflex actions apply --execute` or
`reflex actions undo --execute` (BUILD_PLAN 19). v0.4 has **not been run against a real
account**: the calls below are checked against vendor docs and tested against stubbed APIs only.

### AWS: the `ReflexContain` role

Create it only in the accounts listed in the policy's `scope.aws_accounts`. The explicit deny
keeps Reflex off its own roles, whatever the policy file says.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReflexContain",
      "Effect": "Allow",
      "Action": [
        "iam:UpdateAccessKey",
        "iam:PutUserPolicy",
        "iam:DeleteUserPolicy",
        "iam:PutRolePolicy",
        "iam:DeleteRolePolicy",
        "iam:ListAccessKeys",
        "iam:GetUserPolicy",
        "iam:GetRolePolicy"
      ],
      "Resource": "*"
    },
    {
      "Sid": "NeverReflexItself",
      "Effect": "Deny",
      "Action": "iam:*",
      "Resource": "arn:aws:iam::*:role/Reflex*"
    }
  ]
}
```

| Operation | Action, or why |
|---|---|
| `iam:UpdateAccessKey` | `aws.deactivate_access_key` (`Status=Inactive`) and its undo (`Status=Active`) |
| `iam:PutUserPolicy`, `iam:DeleteUserPolicy` | `aws.deny_all_inline` and its undo; only the inline policy `ReflexDenyAll` |
| `iam:PutRolePolicy`, `iam:DeleteRolePolicy` | `aws.revoke_role_sessions` and its undo; only the inline policy `AWSRevokeOlderSessions` |
| `iam:ListAccessKeys`, `iam:GetUserPolicy`, `iam:GetRolePolicy` | Record each action's before and after state |

Reflex refuses, before anything is sent, any other write, and any inline policy name other
than its own two (`safety.py`, tested).

### Entra ID: a separate containment app

| Permission | Type | Action |
|---|---|---|
| `Application.ReadWrite.All` | Graph application | `entra.disable_service_principal` and its undo: `PATCH /v1.0/servicePrincipals/{id}` setting only `accountEnabled` |

Microsoft lists `Application.ReadWrite.OwnedBy` as the least-privileged permission, but it
only covers apps the caller owns, and the apps Reflex contains aren't its own.

Reflex signs in with `DefaultAzureCredential`. When it carries out or undoes an action, give it
the containment app, never the read-only one: for example `AZURE_CLIENT_ID`,
`AZURE_TENANT_ID` and `AZURE_CLIENT_CERTIFICATE_PATH` in the environment of the scheduled
`reflex react --apply-due --execute` job. Give the tenant the logs came from with
`--entra-tenant` when queueing. Reflex never guesses it from the policy's scope, because an
app ID is the same in every tenant the app is used in. Reflex refuses
any other Graph write, and any PATCH body other than `{"accountEnabled": true|false}`.

Tier 2 actions (`entra.remove_client_secret`, `github.revoke_token`) need no permission:
Reflex never carries them out, and prints the command for a human instead.

## Heal (v0.5)

Heal needs **no new permission**. It reads the same inventory as Explain, with `ReflexReadOnly`
and the read-only Entra and GitHub identities:
- AWS: `sts:GetAccessKeyInfo`, `iam:GetAccessKeyLastUsed`, `iam:ListAccessKeys`;
- Entra: the application's `passwordCredentials`, and its service principal's
  `accountEnabled`;
- GitHub: nothing. GitHub lists no classic tokens to responders.

The prove-dead retest is the one call made **with the old secret**, and only with `--probe`:

| Provider | Retest | Refused when |
|---|---|---|
| AWS | STS `GetCallerIdentity` signed with the old key (needs no permission) | An authentication error such as `UnrecognizedClientException` or `InvalidClientTokenId` |
| Entra | `POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token` with the old secret | `invalid_client`, or `AADSTS7000215`, `7000222` or `7000112` |
| GitHub | `GET /user` with the old token | HTTP 401 |

The Entra token endpoint is on a probe-only allowlist (`safety.check_probe_http`). If the old
secret still works, the token that comes back is dropped unread, and the result is **ALIVE**.

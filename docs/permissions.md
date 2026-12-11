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

**Limits:** `SimulatePrincipalPolicy` evaluates identity policies and the permissions
boundary. Organization SCPs and RCPs, and resource-based policies, can change the answer and
aren't evaluated. Reflex grades what it can't evaluate as Possible.

## Entra ID

Arrives in M6.

## GitHub

Arrives in M7.

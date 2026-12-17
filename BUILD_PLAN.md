# Reflex — Master Build Plan

> **Contain in seconds. Explain in minutes. Heal for good.**
> Reflex is an open-source responder for stolen and leaked cloud credentials. This plan covers
> **v0.1 Explain** in full detail, **v0.2 Sense** in section 17, **v0.3 Shadow** in section 18,
> **v0.4 React** in section 19 and **v0.5 Heal** in section 20. Later versions are outlined in
> section 0.

Planning baseline: 11 December 2026. This is a build specification, not evidence that any
feature exists. Every cloud API, field name, permission and retention period marked
**(verify)** must be checked against current vendor docs before it is coded. Mark anything
unverified in code with `# TODO(verify):`. The results of the docs check on 2026-12-11 are in
`docs/verification.md`; it supersedes the **(verify)** notes below.

---

## 0. Product summary

| | |
|---|---|
| **Problem** | A secret leaks or a token is stolen. Scanners say "found it, and it's live." Then a responder spends hours or days answering four questions by hand across CloudTrail, Entra logs and the GitHub audit log. AI-driven attackers (ARTEX and similar frameworks) now go from a stolen credential to admin in minutes to hours. |
| **v0.1 answer** | `reflex explain` takes one credential and produces a **case report** in minutes: **whose it is, what it can reach, what it did, and what it created.** Read-only, so it's safe to run on day one. |
| **Users** | Incident responders, cloud security engineers, AppSec teams handling secret-scanning alerts, SOC analysts |
| **Providers in v0.1** | AWS access keys, Entra ID app (client) secrets, GitHub personal access tokens |
| **Positioning** | Starts where TruffleHog, Gitleaks and GitGuardian stop. TruffleHog Analyze answers "what can it do"; Reflex adds "what did it do," "what did it create," and an evidence-graded report. It consumes scanner output and doesn't replace scanners. |
| **Stack** | Python 3.12 (distribution `reflex-responder`, import `reflex_responder`, see ADR-0002), uv, Typer CLI, Pydantic v2, boto3, httpx + azure-identity, Jinja2 HTML report, plain JSON/JSONL case folders, pytest, GitHub Actions |

### The road to v1.0

| Version | Theme | Headline | Showcase |
|---|---|---|---|
| **v0.1** | **Explain** | Identify, Reach, Trace, Children for 3 providers | One command turns a leaked key into a full case report |
| v0.2 | Sense | Event intake and detectors (leak, honey touch, tempo + novelty, stolen session, LLM spend) | A lab burst raises one clear alert with reasons |
| v0.3 | Shadow | YAML reflex policies in "would have fired" mode, benign corpus, false-positive table | Published false-positive rate with denominators |
| v0.4 | React | Tier 1 reversible containment, undo, ratify window, never-list, caps | The key goes dark seconds into the burst |
| v0.5 | Heal | Rotation playbooks, prove-dead, short-lived migration, revocation-debt dashboard | Old key retested and refused |
| v1.0 | The Race | Public benchmark: emulated agentic attacker vs Reflex | Race video and write-up |
| v2.0 | Ahead of the Leak | Leak watch, lineage containment, slow-burn detection, Shrink, Sigma and OCSF | Contained before the attacker's first call |

**Why Explain ships first:** it is read-only, useful on its own, and everything later depends
on it. React can't be trusted until Explain can show exactly what a credential is and did.

---

## 1. v0.1 goals

1. **Identify.** From one credential, name the identity behind it: account or tenant, principal,
   owner, creation date, last use, status. Where possible, **without using the leaked secret**.
2. **Reach.** List what the identity can do, graded **Confirmed** (granted and evaluated) or
   **Possible** (granted, but conditions or resource policies could change it). Flag Tier-0
   powers from a reviewed catalog.
3. **Trace.** Build one timeline of everything the credential did, from every available log
   source, split at the leak time into **before** and **after**. Mark activity from networks and
   user agents never seen before the leak.
4. **Children.** Find every credential, identity, role grant or persistence the suspect
   identity created, and trace those too (one level deep in v0.1).
5. **Report.** One case folder per run: a one-page HTML report, Markdown, JSON, and a
   hash-chained ledger of every API call Reflex made.
6. **Honesty.** Every report has a **Coverage** section: which log sources were available,
   their retention, and what Reflex could not see. Absence of evidence is never shown as
   evidence of absence.
7. **Proof.** A lab emulator writes a ground-truth file of every action it took. CI and the
   live lab score Reflex's timeline against it.

## 2. Non-goals for v0.1

- **No writes to any cloud, ever.** No containment, no rotation, no revocation. The report
  prints recommended commands for a human to run. Containment is v0.4.
- No streaming or alerting (v0.2).
- No providers beyond AWS, Entra and GitHub. No OAuth app grants, Slack, LLM keys yet.
- No S3 or Lambda data events unless the user points Reflex at a trail or CloudTrail Lake.
- No web UI. The static HTML report is the UI.
- No running real offensive tools, ARTEX or otherwise. The lab emulator is a short scripted
  replay written for this project.

---

## 3. Safety: read-only by construction

| Rule | How it's enforced | Test |
|---|---|---|
| Reflex never changes anything | **AWS:** a botocore `before-call` hook rejects any operation not on `ALLOWED_AWS_OPS` before it is sent. **Graph, ARM, GitHub:** one shared `httpx` client allows `GET` only, plus `POST` to Azure Resource Graph query and Graph `$batch` with GET-only inner requests. | Unit tests call a write operation and assert it's blocked before the network |
| The leaked secret never touches disk or logs | Secrets enter only via `--stdin` or `--from-file`, never as a CLI argument. Held in a `SecretStr`. A logging filter redacts the exact value. Only derived values are stored: type, SHA-256 fingerprint, first 4 and last 4 characters. | A test scans every output file, log line and exception text for the secret: zero hits |
| Using the leaked secret is opt-in | Identify uses the responder's own read-only access first. Calling the provider *with* the leaked credential (`--probe`) is off by default, and every probe is recorded. | Default runs make zero calls authenticated by the leaked secret |
| Reflex can tell its own activity apart | Every Reflex call sets a user agent `reflex/0.1 case/<case-id>` (`user_agent_extra` in botocore, a header elsewhere). Trace moves matching events to a **Responder activity** section. | Lab test: zero Reflex calls in the suspect timeline |
| Reflex audits itself | On start, `reflex doctor` lists the responder's own permissions and warns if it holds any write permission (finding `RFX-R-007`). | Fixture with an over-privileged responder raises the finding |
| A refused secret argument | If any argv value matches a known secret pattern, refuse and say why (it's now in shell history; treat it as leaked). | CLI test |

---

## 4. Architecture

```
  credential (stdin / file / key ID)
            |
            v
   +------------------+
   |  intake          |  classify type, fingerprint, never store the value
   +------------------+
            |
            v
   +------------------+      provider plugin (aws | entra | github)
   |  provider.match  |----> identify -> reach -> trace -> children
   +------------------+            |        |        |         |
                                   v        v        v         v
                         +-------------------------------------------+
                         |  case: Identity, Grants, Events, Children |
                         |  + ledger.jsonl (hash-chained API calls)  |
                         +-------------------------------------------+
                                            |
                        +---------+---------+----------+----------+
                        v         v         v          v          v
                    terminal   report.html report.md case.json  findings
```

Every provider implements the same four functions. That's the whole design:

```python
class Provider(Protocol):
    name: str
    def matches(self, cred: CredentialRef) -> bool: ...
    def identify(self, cred: CredentialRef, ctx: Ctx) -> Identity: ...
    def reach(self, ident: Identity, ctx: Ctx) -> list[Grant]: ...
    def trace(self, ident: Identity, window: Window, ctx: Ctx) -> list[Event]: ...
    def children(self, ident: Identity, events: list[Event], ctx: Ctx) -> list[Child]: ...
```

`Ctx` carries the source mode (`live` or `replay`), the ledger, the case ID and the leak time.
**Every API call goes through a `Source`** with a live and a replay implementation, so tests,
CI and the demo run offline from recorded fixtures.

### 4.1 Core models (Pydantic)

| Model | Key fields |
|---|---|
| `CredentialRef` | `kind` (aws_access_key, entra_client_secret, github_classic_pat, github_fine_grained_pat), `fingerprint`, `display` (`AKIA…WXYZ`), `key_id` (AWS), `hint` (Entra, first 3 chars), `hashed_token` (GitHub), `app_id` (Entra, optional) |
| `Identity` | `provider`, `account_or_tenant`, `principal_id`, `principal_name`, `principal_type`, `owners`, `created_at`, `last_used_at`, `status`, `credential_id` |
| `Grant` | `action_or_permission`, `scope`, `via` (direct, group, role, assumable role), `grade` (Confirmed, Possible), `tier0` (bool), `source` |
| `Event` | `time`, `source` (cloudtrail, entra_signin, entra_audit, azure_activity, github_audit), `action`, `target`, `result` (success, denied, error), `ip`, `user_agent`, `region`, `phase` (before_leak, after_leak), `novel_network`, `novel_agent`, `responder` (bool), `raw_ref` |
| `Child` | `kind` (access_key, role_session, user, role, app_secret, role_assignment, ssh_key, deploy_key, webhook, …), `id`, `created_at`, `created_by_event`, `still_exists` |
| `Coverage` | per source: `available`, `retention_days`, `window_covered`, `reason_if_missing` |
| `Finding` | `id` (RFX-E-xxx), `severity`, `title`, `evidence` (event or grant refs) |

### 4.2 Case folder

```
cases/RFX-20261211-a1b2/
  case.json          identity, grants, children, coverage, findings
  timeline.jsonl     one Event per line, sorted by time
  ledger.jsonl       every API call Reflex made, hash-chained
  report.html        self-contained, one page
  report.md          same content for tickets and PRs
```

The ledger is the adjudicator pattern: each line holds `prev_hash`, `time`, `op`, `params_digest`,
`response_digest`, `hash`. `reflex verify <case>` recomputes the chain.

---

## 5. Repo layout

```
reflex/
  src/reflex_responder/
    cli.py                 Typer: explain, replay, doctor, verify
    intake.py              secret intake, classification, fingerprints, redaction filter
    models.py              CredentialRef, Identity, Grant, Event, Child, Coverage, Finding
    case.py                case lifecycle, folder writing
    ledger.py              hash-chained JSONL
    safety.py              AWS op allowlist hook, httpx method allowlist, self-audit
    timeline.py            merge, sort, leak split, novelty marking, burst grouping
    findings.py            finding rules RFX-E-xxx
    sources/
      base.py              Source protocol, record/replay
      aws.py  entra.py  github.py
    providers/
      base.py              Provider protocol
      aws.py  entra.py  github.py
    catalogs/
      aws_tier0.yaml       high-risk IAM actions, with sources
      entra_tier0.yaml     high-risk Graph permissions, directory roles, Azure roles
      github_tier0.yaml    high-risk scopes and fine-grained permissions
      children.yaml        event names that create children, per provider
    report/
      render.py
      templates/case.html.j2  case.md.j2
  fixtures/
    burst-aws/             recorded responses + ground_truth.jsonl + expected_case.json
    burst-entra/
    burst-github/
  lab/
    aws/                   Terraform: sandbox user, key, honey secret, role, budget alarm
    entra/                 Terraform (azuread + azurerm): app, secret, roles, vault
    github/                setup notes and script for a lab org
    emulate/               burst_aws.py  burst_entra.py  burst_github.py
  tests/
  docs/
    permissions.md         exact read-only permissions per provider
    methodology.md         grades, novelty, children, coverage rules
    threat-model.md
    findings/              one page per finding ID
    adr/
  .github/workflows/       ci.yml  release.yml  pages.yml
  BUILD_PLAN.md  AGENTS.md  README.md  SECURITY.md  CHANGELOG.md  LICENSE (MIT)
```

---

## 6. CLI

```
reflex explain --stdin [--app-id <id>] [--org <github-org>] [--leaked-at <ISO time>]
               [--since 90d] [--probe] [--out cases/]
reflex explain --aws-key-id AKIA...          # AWS needs only the key ID, not the secret
reflex replay fixtures/burst-aws             # full run from recorded responses, offline
reflex doctor [--provider aws|entra|github]  # what can Reflex see, before you need it
reflex verify cases/RFX-20261211-a1b2        # check the ledger chain
```

`reflex doctor` is worth demoing on its own: it tells a team which log sources, licences and
retention they're missing **before** an incident. Example output: "Entra sign-in logs: available
via Graph, 30-day retention. GitHub audit log: not available, organization is not on Enterprise
Cloud. Trace for GitHub will be Unknown."

The terminal output ends with a verdict line, for example:

```
AKIA…WXYZ belongs to IAM user legacy-ci-deployer in 1111…1111. ACTIVE.
Reach: 3 Tier-0 actions (iam:CreateAccessKey, secretsmanager:GetSecretValue, sts:AssumeRole).
After the leak (10:02 UTC): 41 calls from 1 new network, 1 new access key, 1 role session.
Report: cases/RFX-20261211-a1b2/report.html
```

---

## 7. Providers

### 7.1 Intake and classification

| Kind | Pattern | Derived values |
|---|---|---|
| AWS long-term key | `AKIA[0-9A-Z]{16}` (key ID); secret is 40 chars | key ID is enough |
| AWS temporary key | `ASIA[0-9A-Z]{16}` | traced as a session, not identified as a user |
| GitHub classic PAT | `ghp_` + 36 | `hashed_token` = base64(SHA-256(token)) |
| GitHub fine-grained PAT | `github_pat_` + … | `hashed_token` |
| GitHub OAuth / app tokens | `gho_`, `ghu_`, `ghs_` | classified and reported as out of scope for v0.1 |
| Entra client secret | contains `Q~` after a 3-character prefix **(verify against test secrets)** | `hint` = first 3 characters |

The `hashed_token` format (SHA-256, then base64) matches GitHub's documented audit-log search.
Test it against a known lab token before relying on it.

### 7.2 AWS

**Identify, without the secret:**
1. `sts:GetAccessKeyInfo(AccessKeyId)` from the responder's own account → owning account ID.
2. If that account is in your organization, assume `ReflexReadOnly` in it. Otherwise stop and
   report "account outside your organization": Identify gives the account ID only, and Reach
   and Trace are Unknown.
3. `iam:GetAccessKeyLastUsed` → user name, last used date, service, region.
4. `iam:ListAccessKeys` for that user → status (Active/Inactive) and creation date.
   `iam:GetUser` → tags, creation date, permissions boundary.

**Reach:**
- Collect identity policies: attached and inline user policies, plus attached and inline
  policies of each group from `ListGroupsForUser`.
- Run `iam:SimulatePrincipalPolicy` on the user ARN with the action list from
  `catalogs/aws_tier0.yaml` (for example `iam:CreateAccessKey`, `iam:AttachUserPolicy`,
  `iam:PassRole`, `sts:AssumeRole`, `secretsmanager:GetSecretValue`, `ssm:GetParameter`,
  `kms:Decrypt`, `s3:GetObject`, `ec2:RunInstances`, `lambda:UpdateFunctionCode`,
  `bedrock:InvokeModel`) with resource `*`. `allowed` → **Confirmed** at `*`; allowed only for
  specific resources → **Possible**, with the resource listed.
- **Assumable roles (one hop):** `iam:ListRoles`, parse each trust policy for this user's ARN or
  the account root, then simulate `sts:AssumeRole` on those role ARNs. Roles that trust the
  account root depend on the user's own policy: grade them by the simulation.
- **Limits, stated in the report:** the simulation covers identity policies and the
  permissions boundary. Whether it reflects SCPs and RCPs **(verify)** decides how they're
  labelled. Resource-based policies are not evaluated unless passed in. Anything not evaluated
  is graded Possible, never Confirmed.

**Trace:**
- `cloudtrail:LookupEvents` with `AttributeKey=AccessKeyId`, in **every enabled region**
  (`ec2:DescribeRegions`). It covers management events from the last 90 days. The API is limited
  to **2 requests per second per account per region**, with up to 50 results a page. Run regions
  in parallel with a per-region token bucket and exponential backoff on throttling.
- **Follow sessions:** for each `AssumeRole`, `GetSessionToken` or `GetFederationToken` event,
  read `responseElements.credentials.accessKeyId` (an `ASIA…` key) and trace that key too. These
  become Children of kind `role_session`.
- Optional: `--trail-bucket` or `--cloudtrail-lake` for data events and history beyond 90 days.
  This is a stretch goal for v0.1.
- Map each event: `eventTime`, `eventName`, `eventSource`, `errorCode` (denied when
  `AccessDenied*` or `UnauthorizedOperation`), `sourceIPAddress`, `userAgent`, `awsRegion`,
  request and response targets.
- **Delivery delay:** CloudTrail events usually appear within minutes, not instantly **(verify
  typical delay)**. The report records the newest event time seen, and the lab waits for it.

**Children (from `catalogs/children.yaml`):** `CreateAccessKey`, `CreateUser`,
`CreateLoginProfile`, `CreateRole`, `AttachUserPolicy`, `PutUserPolicy`, `AttachRolePolicy`,
`PutRolePolicy`, `UpdateAssumeRolePolicy`, `CreatePolicyVersion`, sessions from `AssumeRole`,
`ImportKeyPair`, `CreateKeyPair`, `RunInstances` (with an instance profile). For each child,
check `still_exists` with a read call.

**Minimum permissions** (`docs/permissions.md`, role `ReflexReadOnly`):

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "ReflexReadOnly",
    "Effect": "Allow",
    "Action": [
      "sts:GetAccessKeyInfo", "sts:GetCallerIdentity",
      "iam:GetAccessKeyLastUsed", "iam:ListAccessKeys", "iam:GetUser", "iam:ListUsers",
      "iam:ListAttachedUserPolicies", "iam:ListUserPolicies", "iam:GetUserPolicy",
      "iam:ListGroupsForUser", "iam:ListAttachedGroupPolicies", "iam:ListGroupPolicies",
      "iam:GetGroupPolicy", "iam:GetPolicy", "iam:GetPolicyVersion",
      "iam:ListRoles", "iam:GetRole", "iam:SimulatePrincipalPolicy",
      "cloudtrail:LookupEvents", "cloudtrail:DescribeTrails", "ec2:DescribeRegions"
    ],
    "Resource": "*"
  }]
}
```

`ALLOWED_AWS_OPS` in `safety.py` mirrors this list exactly, plus `sts:AssumeRole` into
`ReflexReadOnly` only.

### 7.3 Entra ID (app client secrets)

**Identify, without the secret:**
1. With `--app-id`: `GET /applications(appId='{appId}')?$select=id,appId,displayName,passwordCredentials,createdDateTime`.
   Match the secret's first 3 characters to `passwordCredentials[].hint` to find the exact
   `keyId`, its start and end dates, and its display name.
2. Without `--app-id`: page through applications with the same `$select` and match hints. If
   several match, list the candidates and ask for `--app-id`. Never guess.
3. `GET /servicePrincipals(appId='{appId}')` → service principal object ID and status.
   `GET /applications/{id}/owners` → owners, the people to call.

**Reach:**
- **Graph and other API app roles:** `GET /servicePrincipals/{id}/appRoleAssignments`. Resolve
  each `appRoleId` to its name from the resource service principal's `appRoles` **at runtime**,
  never from hard-coded GUIDs.
- **Directory roles:** `GET /roleManagement/directory/roleAssignments?$filter=principalId eq '{spId}'`,
  plus eligibility schedules.
- **Azure RBAC:** one Azure Resource Graph query over `authorizationresources` for role
  assignments where `principalId` is the service principal, joined to role definition names.
  Legacy Key Vault access policies come from a Resource Graph query on vault properties
  **(verify field path)**.
- **Escalation, one hop:** `GET /servicePrincipals/{id}/ownedObjects`. Owning another app or
  service principal means it can add a credential and become that app. Grade it Possible and
  list that app's own Tier-0 grants.
- `catalogs/entra_tier0.yaml`: for example `RoleManagement.ReadWrite.Directory`,
  `AppRoleAssignment.ReadWrite.All`, `Application.ReadWrite.All`, `Directory.ReadWrite.All`,
  `Mail.Read` (app-only), the directory roles Global Administrator, Privileged Role Administrator,
  Application Administrator and Cloud Application Administrator, and the Azure roles Owner,
  User Access Administrator, Contributor at subscription scope or higher, and Key Vault Secrets
  Officer/User. Every entry needs `source:` and `verified:`.

**Trace:**
- **Service principal sign-ins:** Graph beta `GET /auditLogs/signIns?$filter=appId eq '{appId}'
  and signInEventTypes/any(t: t eq 'servicePrincipal')` with a date range. Needs Entra P1 or P2
  and `AuditLog.Read.All`. Filter to the leaked secret using its credential key ID if Graph
  exposes it **(verify: `servicePrincipalCredentialKeyId` is documented in the Log Analytics
  table, not yet confirmed on the Graph resource)**.
- **Preferred when present:** if sign-in logs are exported to Log Analytics or Sentinel, query
  `AADServicePrincipalSignInLogs` with `ServicePrincipalCredentialKeyId == keyId`. That's the
  most precise filter, and retention is whatever the workspace keeps.
- **Directory changes:** `GET /auditLogs/directoryAudits?$filter=initiatedBy/app/appId eq '{appId}'`.
- **Azure control plane:** the Activity Log, filtered by the service principal as caller, from
  the last 90 days **(verify which ID appears as caller)**.
- **Optional, if exported to a workspace:** `MicrosoftGraphActivityLogs` (which Graph calls the
  app made, so you see what data it read) and Key Vault diagnostic logs (which secrets it read).
- Retention is typically 30 days for sign-in and audit logs with P1 or P2 **(verify)**. Coverage
  reports the exact window.

**Children:** directory audit activities such as "Add service principal credentials,"
"Update application – Certificates and secrets management," "Add app role assignment to service
principal," "Add member to role," "Add owner to application/service principal," "Consent to
application," "Add delegated permission grant," "Add user" **(verify exact display names from a
lab tenant and store them in the catalog)**. Azure: `Microsoft.Authorization/roleAssignments/write`,
Key Vault access policy writes, `Microsoft.ManagedIdentity/userAssignedIdentities/write`,
`Microsoft.Compute/virtualMachines/runCommand/action`.

**Minimum permissions:** app `reflex-responder` with certificate auth (no client secret, for
obvious reasons): `Application.Read.All`, `Directory.Read.All`, `AuditLog.Read.All`,
`RoleManagement.Read.Directory`. Azure Reader at management group scope. Optional Log Analytics
Reader on the Sentinel workspace. Verify each one is needed.

### 7.4 GitHub (personal access tokens)

**Identify:**
1. **Without the token:** compute `hashed_token` and search the org audit log:
   `GET /orgs/{org}/audit-log?phrase=hashed_token:"<URI-escaped value>"`. A hit names the actor
   (the token owner) and gives you the token's history in one step. Needs GitHub Enterprise Cloud
   and an org owner token with audit-log read.
2. **With `--probe`:** `GET /user` using the leaked token → login. For classic PATs, the
   `X-OAuth-Scopes` response header lists scopes. The token-expiration response header gives
   expiry **(verify header name)**. The probe is recorded in the ledger and tagged with Reflex's
   user agent.

**Reach:**
- Classic PAT: scopes from the probe, the owner's org role (`GET /orgs/{org}/memberships/{user}`)
  and repositories where the owner is admin.
- Fine-grained PAT: org owners can list fine-grained PATs with access to the org via
  `GET /orgs/{org}/personal-access-tokens` (owner, repository selection, permissions, expiry,
  last used) and `/personal-access-tokens/{id}/repositories` **(verify fields; check whether any
  field matches a specific token, otherwise narrow by owner and last-used time and say so)**.
- `catalogs/github_tier0.yaml`: `workflow`, `admin:org`, `write:packages`, `delete_repo`,
  `admin:repo_hook`, fine-grained `actions: write`, `secrets: write`, `administration: write`,
  `contents: write` on repos that deploy. Write access to workflows is the classic route to CI
  secrets.

**Trace:**
- Org audit log by `hashed_token` covers API and web events. **Git events (clones, pushes) are
  not returned by search.** They need an audit-log export or stream **(verify)**. The report
  says so in Coverage.
- Without Enterprise Cloud, Trace is **Unknown**, and the report says exactly that. Don't fake
  coverage.

**Children:** audit events such as `public_key.create`, `repo.add_member`, `org.add_member`,
`hook.create`, `org.add_outside_collaborator`, `integration_installation.create`,
`oauth_authorization.create`, deploy-key creation, and workflow file changes **(verify exact
action names and store them in the catalog)**.

---

## 8. Timeline logic (`timeline.py`)

1. Merge events from all sources, convert to UTC, sort.
2. **Responder split:** events whose user agent contains `reflex/` go to Responder activity.
3. **Leak split:** with `--leaked-at`, events are `before_leak` or `after_leak`. Without it, use
   the earliest secret-scanning alert time if given, otherwise no split, and the report says so.
4. **Novelty:** build a baseline of networks (IP and, where available, ASN) and user agents
   from `before_leak` events. Mark `after_leak` events from outside the baseline as
   `novel_network` or `novel_agent`. This is the seed of v0.2's novelty detector.
5. **Burst grouping:** consecutive events less than 5 seconds apart from the same network form
   a burst. Show calls per second, distinct services and denied count. A burst with many denied
   calls across many services is an enumeration sweep, the agentic signature from published
   ARTEX reporting (for example 27 AWS probe events in 23 seconds).

## 9. Findings (v0.1)

| ID | Finding | Severity |
|---|---|---|
| RFX-E-001 | Credential is still active | High |
| RFX-E-002 | Used after the leak from a network never seen before | Critical |
| RFX-E-003 | Created a child credential or identity | Critical |
| RFX-E-004 | Can reach a Tier-0 permission | High |
| RFX-E-005 | Enumeration burst (many denied calls across services in seconds) | High |
| RFX-E-006 | Long-lived credential (older than 90 days, or no expiry) | Medium |
| RFX-C-001 | Log source missing or retention shorter than the investigation window | Info, always shown |
| RFX-R-007 | Responder identity holds write permissions | Warning |

Each finding gets a page in `docs/findings/` with meaning, evidence used, and what to do.

## 10. Report (`report.html`)

One page, readable by an analyst in two minutes and by a manager in twenty seconds:

1. **Verdict block:** the verdict sentence from section 6, status badge, finding chips.
2. **Next moves:** exact commands for a human, for example
   `aws iam update-access-key --user-name … --access-key-id … --status Inactive`. One line per
   child too. Reflex never runs them in v0.1.
3. **Timeline:** before and after the leak, bursts collapsed with a calls-per-second strip,
   novel events in the accent colour. Each row links to its raw event.
4. **Reach:** table of grants, graded, Tier-0 first.
5. **Children:** what was created, when, by which event, and whether it still exists.
6. **Coverage:** each source, available or not, the window covered, and why if missing.
7. **Responder activity:** Reflex's own calls, separate.
8. **Evidence:** ledger head hash and `reflex verify` instructions.

Same visual identity as the concept page: white ground, near-black ink, vermilion accent,
Sofia Sans Condensed headings, Instrument Sans body. Self-contained file, no external loads.

---

## 11. Lab: "The Burst"

A small, cheap, disposable lab per provider. Each emulator performs a fixed script and writes
`ground_truth.jsonl`, one line per action: time, API, target, expected result, and whether it
creates a child.

### 11.1 AWS lab (`lab/aws`, Terraform)

- A **separate sandbox account**, with a budget alarm at a few dollars and everything tagged
  `reflex-lab`.
- IAM user `legacy-ci-deployer` with one access key. Its policy allows: list and get on one lab
  bucket, `secretsmanager:GetSecretValue` on one honey secret, `iam:CreateAccessKey` on itself,
  `sts:AssumeRole` into `lab-ops-readonly`.
- The key is written to a git-ignored local file only.

**Emulator script (`lab/emulate/burst_aws.py`):**
1. Normal "before" traffic from your home IP: a few `ListBuckets` calls with a normal user agent.
   Record this time as the leak time.
2. The burst, with a distinct user agent and (ideally) from a different network such as a
   cloud shell: `GetCallerIdentity`, then about 25 list/describe calls across services in about
   20 seconds, most of them denied.
3. `GetObject` on the lab bucket and `GetSecretValue` on the honey secret.
4. `CreateAccessKey` on itself: the child.
5. `AssumeRole` into `lab-ops-readonly`, then `ListRoles` with the session: the session child.
6. Clean-up is a separate command, so the evidence exists while Reflex runs.

### 11.2 Entra lab (`lab/entra`, Terraform azuread + azurerm)

- Use a test tenant with an Entra P1/P2 trial for sign-in logs **(verify availability)**.
- App `legacy-sync-app` with one client secret, Graph `User.Read.All` (application),
  `Application.ReadWrite.OwnedBy`, owner of itself, Reader on one resource group, Key Vault
  Secrets User on a lab vault holding a honey secret.
- Emulator: client-credentials token, list users, read the honey secret, then add a new client
  secret to its own app (the child).

### 11.3 GitHub lab (`lab/github`)

- A lab org with a fine-grained PAT scoped to one lab repo.
- Emulator: read the repo, add a deploy key (the child), create a webhook to a dead address.
- Audit-log search needs Enterprise Cloud. Use a trial if available **(verify)**. Otherwise
  record the fixture by hand from documented response shapes, and label the GitHub fixture
  **synthetic** in the repo and report.

### 11.4 Recording fixtures

`reflex explain --record fixtures/burst-aws` saves every raw response through the `Source` layer,
then sanitizes: account IDs → `111111111111`, IPs → documentation ranges (`203.0.113.0/24`,
`198.51.100.0/24`), names kept. Commit the fixture with `ground_truth.jsonl` and the expected
`case.json`. CI runs `reflex replay` against it.

---

## 12. Milestones

Each milestone is one PR. Each ends with something runnable, automated verification, a merge,
and a clean stop point. If the build stops after M5, it's still a finished portfolio piece.

| # | Milestone | Build | Done when |
|---|---|---|---|
| **M0** | Repo and guardrails | uv project, ruff, mypy, pytest, pre-commit, gitleaks in CI, Typer skeleton, `AGENTS.md`, ADR-0001 (read-only by construction) | CI green; `reflex --version` |
| **M1** | Intake | Secret intake (stdin and file), classification table, fingerprints, `hashed_token`, redaction filter, argv refusal | Secret-hygiene test passes; every pattern has positive and negative tests |
| **M2** | Case, ledger, report | Models, case folder, hash-chained ledger, `reflex verify`, HTML and Markdown report from a hand-written fixture | Snapshot test of the report; tampering with one ledger line fails `verify` |
| **M3** | AWS Identify and Reach | Source layer (live and replay), safety hook, GetAccessKeyInfo through SimulatePrincipalPolicy, assumable roles, Tier-0 catalog | A blocked write op is proven in tests; Reach fixture matches its expected grants |
| **M4** | AWS Trace and Children | Multi-region LookupEvents with throttling, session following, responder split, leak split, novelty, bursts, child detection | Unit tests for each timeline rule; throttle test with a fake 2 TPS limit |
| **M5** | The Burst (AWS) | Terraform lab, emulator with ground truth, record and sanitize, replay test in CI, first findings | **Release gate (13) met for AWS.** Demo GIF of `reflex explain --aws-key-id …` and the report |
| **M6** | Entra provider | Identify by hint, Reach (app roles, directory roles, Resource Graph, owned objects), Trace (sign-ins, audits, activity), Children, Entra lab and fixture | Release gate met for Entra on its fixture |
| **M7** | GitHub provider | Hashed-token search, optional probe, Reach, Trace, Children, fixture (live or synthetic, labelled) | Release gate met for GitHub on its fixture |
| **M8** | Doctor, docs, release | `reflex doctor`, Coverage section polish, `docs/permissions.md`, `methodology.md`, `threat-model.md`, findings pages, README with GIF, a one-page site, signed release `v0.1.0` | A stranger can run the replay demo in under 5 minutes from the README |

## 13. v0.1 release gate

Every number is measured, with its denominator, and published in `docs/results-v0.1.md`.
v0.1.0 shipped with this gate met on synthetic fixtures; the live rows move to v0.1.1
(`docs/adr/0003-ship-v0.1-on-synthetic-fixtures.md`).

| Gate | Target |
|---|---|
| **Trace recall** vs ground truth (management events the emulator performed) | 100% on fixtures; live lab number published as measured |
| **Children recall** | 100% of created children found, on fixtures and live |
| **Responder contamination** | 0 Reflex calls in the suspect timeline |
| **Secret hygiene** | 0 occurrences of any test secret in any output, log, ledger or exception |
| **Read-only** | Every write path is blocked in tests; the live lab shows zero write events from `ReflexReadOnly` in CloudTrail |
| **Time to report** | Measured on the live AWS lab, excluding CloudTrail delivery delay; target under 5 minutes |
| **Coverage honesty** | Every fixture with a missing source shows it in Coverage and never as "no activity" |

## 14. Risks and how they're handled

| Risk | Handling |
|---|---|
| LookupEvents limit (2 req/s per region) makes big accounts slow | Parallel regions, token bucket, progress bar, optional trail or Lake source |
| CloudTrail delivery delay hides the newest events | Report shows "newest event seen"; lab waits; re-run is cheap |
| Entra sign-in logs need P1/P2 and keep about 30 days | `doctor` warns ahead of time; Coverage states the window; prefer the workspace |
| GitHub audit API needs Enterprise Cloud | Trace marked Unknown; synthetic fixture labelled; probe path still gives Identify and Reach |
| Simulation doesn't see every policy type | Grade Possible, never Confirmed, for anything not evaluated; state it in methodology |
| A key from an account outside your org | Identify gives the account ID; everything else Unknown; report says who to contact (AWS abuse) |
| Exact API fields or event names change | Catalogs with `source:` and `verified:`; `TODO(verify)` markers; recorded fixtures catch drift |

## 15. How to talk about v0.1

**One line:** "Give Reflex a leaked key and in a few minutes it tells you whose it is, what it can
reach, what it did after the leak, and what it created, all read-only, with a report you could
hand to an incident commander."

**What makes it senior:** read-only by construction, the secret never touches disk, Reflex
separates its own activity from the attacker's, every claim is graded, missing logs are shown as
gaps instead of silence, and every number is measured against a lab ground truth.

**How it ties to your portfolio:** snare's honey keys and bomb-squad's malicious-package findings
are the leaks Reflex investigates; jackal's AiTM and device-code detections become v0.2 triggers;
case-zero receives the case; adjudicator's ledger pattern is reused.

## 16. Reference

- GitHub: identifying audit log events performed by an access token (organization, Enterprise
  Cloud): https://docs.github.com/en/enterprise-cloud@latest/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/identifying-audit-log-events-performed-by-an-access-token
- AWS: LookupEvents API (2 TPS per account per region, 90 days, 50 per page):
  https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html
- AWS: CloudTrail quotas: https://docs.aws.amazon.com/general/latest/gr/ct.html
- Microsoft: service principal sign-ins:
  https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-service-principal-sign-ins
- Microsoft: service principal sign-in table reference (credential key ID):
  https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-service-principal-table

---

## 17. v0.2 Sense

**One line:** Explain answers "what did this leaked key do?" once someone says it leaked. Sense
notices on its own: it reads the same logs and raises **one clear alert, with its reasons**, when
a credential starts acting like a stolen one.

### 17.1 Goals

1. **Read logs people already have.** `reflex sense <files…>` reads exported log files:
   CloudTrail (`{"Records": […]}` as delivered to S3, `.json` or `.json.gz`, and the output of
   `aws cloudtrail lookup-events`), the GitHub audit log (JSON export or JSONL stream), Entra
   service principal sign-ins (Graph JSON), and Reflex's own `timeline.jsonl`. **(verify)** each
   format's fields against vendor docs before coding.
2. **Learn what normal looks like** per credential from the earlier part of the input (or a
   saved baseline): networks, user agents, services, regions, call rate.
3. **Detect** with six small, explainable detectors (17.3). Each returns signals that cite the
   exact events behind them.
4. **Alert once.** Signals for the same credential within an hour merge into one alert with a
   severity, plain-language reasons, the evidence, and the `reflex explain` command to run next.
5. **Proof.** Every attack fixture raises exactly the expected alert; a benign corpus raises
   none. Measured, with denominators, in `docs/results-v0.2.md`.

### 17.2 Non-goals for v0.2

- **Still read-only, and no cloud calls at all.** Sense reads files only. A live, read-only poll
  through the existing Source layer is v0.2.x.
- No containment (v0.4), no streaming infrastructure (EventBridge, Kafka), no machine learning.
- No Entra *user* session detections (AiTM, device-code phishing): that's jackal's job, and its
  alerts can feed Reflex later.
- No web UI.

### 17.3 Detectors

| ID | Detector | Fires when | Severity |
|---|---|---|---|
| `RFX-S-001` | **Honey touch** | Any event by a credential listed in `honey.yaml` (AWS key IDs, GitHub `hashed_token`s, Entra app IDs). Decoys have no legitimate use. | critical |
| `RFX-S-002` | **Known leak used** | A credential in a secret-scanner report (gitleaks or TruffleHog JSON) is used after the finding's time. AWS key IDs are read directly; GitHub tokens are hashed in memory to `hashed_token`. Raw secrets never leave memory. | critical |
| `RFX-S-003` | **Machine-speed burst from a new place** | At least 5 calls, each at most 5 s after the last, from one network, where the network or user agent was never seen for this credential. Reasons give calls per second, services touched and denied calls. | high |
| `RFX-S-004` | **Session used from elsewhere** | An AWS temporary key (`ASIA…`) is used from a network other than the one its issuing `AssumeRole`/`AssumeRoleWithWebIdentity`/`AssumeRoleWithSAML`/`GetSessionToken`/`GetFederationToken` call came from. Needs the issuing call in the logs; calls made through an AWS service (a service name instead of an IP) are not compared. The burst rule also treats a session's issuing network as known. | high |
| `RFX-S-005` | **AI model spend** | A credential with no Bedrock history invokes a model (`InvokeModel`, `Converse` and their streaming forms; `StartAsyncInvoke`, bidirectional streams and `bedrock-mantle` `CreateInference` are data events), turns model access on or prompt logging off, or makes 2 distinct look-around calls. Critical when prompt logging is turned off. Event names checked 2026-12-11 (docs/verification.md). | high |
| `RFX-S-006` | **App signed in from a new network** | An Entra app secret with at least 3 earlier sign-ins signs in from a network it never used. Workload identities sign in from fixed infrastructure; people and AWS keys roam too much for this rule. Added while building S3: without it, a leaked Entra secret used at human speed raised nothing. | medium |

Detectors are pure functions: events, baseline and config in; signals out. Each lives in its own
module with its own tests and a page in `docs/detectors.md`.

### 17.4 Shapes

- `Event` gains an optional `principal` (ARN, app ID or GitHub login).
- `Signal`: detector ID, credential, time, severity, reason (one sentence), evidence refs.
- `Alert`: ID, credential and principal, first and last signal time, severity (the highest),
  reasons, evidence, signals, and `next`: the exact `reflex explain …` command with
  `--leaked-at` set to the first signal.
- Output folder: `alerts.jsonl`, `alerts.md`, `baseline.json`. Exit code **5** when alerts were
  raised, so scripts and schedulers can react.

### 17.5 Milestones

| # | Milestone | Build | Done when |
|---|---|---|---|
| **S1** | Intake and baseline | Parsers for the four formats, `principal` on `Event`, baseline builder, `reflex sense` printing events per credential; the three v0.1 bursts written out as log files | Each burst's log files parse into the same events Explain sees |
| **S2** | First detectors | `RFX-S-001` honey, `RFX-S-002` known leak (scanner report intake), `RFX-S-003` burst; honey and leak fixtures | Each fixture raises its signal; scanner secrets appear in no output (test) |
| **S3** | Session, AI spend, workload | `RFX-S-004`, `RFX-S-005`, `RFX-S-006`; session-theft and LLMjacking fixtures; event names checked against docs | Each fixture raises its signal |
| **S4** | Alerts and gate | Grouping into alerts, `alerts.md`, exit code 5, `explain` handoff, a benign corpus fixture (CI bots, people in several regions, a known deploy burst, nightly jobs), the v0.2 gate, `docs/detectors.md`, `docs/results-v0.2.md`, release notes draft | v0.2 gate passes in CI |

### 17.6 v0.2 release gate (synthetic fixtures)

| Gate | Target |
|---|---|
| **Detection** | Every attack fixture raises exactly one alert, for the right credential, with the expected detector IDs |
| **False alerts** | 0 alerts on the benign corpus (v0.3 measures this on a larger corpus) |
| **Time to detect** (log time) | Honey and leak: the first event. Burst: by its 5th call. Session and AI spend: the first offending call |
| **Secret hygiene** | No scanner-report secret in any output, log or exception |
| **No cloud calls** | `reflex sense` makes none (enforced in tests) |

### 17.7 How to talk about v0.2

"Explain tells you what a leaked key did. Sense notices it in the first place: it learns what
each credential normally does from your existing logs, and raises one alert with plain reasons
when it sees a decoy touched, a known-leaked key used, a machine-speed burst from somewhere new,
a session used from elsewhere, or AI models running on your bill."

---

## 18. v0.3 Shadow

**One line:** before Reflex is allowed to touch anything (v0.4 React), it runs its response rules
in **"would have fired"** mode on a large corpus and publishes how often they would have hit
the wrong credential, with denominators.

v0.2's benign corpus was 711 events that its author wrote alongside the detectors, so its "0
false alerts" proves little. v0.3 is about measuring properly: a corpus big and varied enough to
include awkward but innocent behaviour, generated before any tuning, and scored on held-out data.

### 18.1 Goals

1. **Reflex policies in YAML.** A policy file says which alerts lead to which containment
   action. It also holds the guards v0.4 will enforce: a never-list, caps, a ratify window and
   expiring suppressions. In v0.3 the only mode is `shadow`.
2. **`reflex shadow`** runs Sense, applies the policies and writes **decisions**. A decision
   records:
   - what Reflex would have done, to which credential, and at what log time;
   - which guard stopped it, if any;
   - what it would have broken: the blast radius, worked out from the baseline.
3. **A synthetic organisation** generator. It builds a month of logs for dozens of credentials
   of realistic kinds, including innocent behaviour that looks suspicious, and injects labelled
   attacks.
4. **The false-positive table.** For each detector and each policy: alerts and would-be
   containments on benign credentials, per credential-day, plus recall on the injected attacks.
   Every false positive is listed with its cause. Results go in `docs/results-v0.3.md`.
5. **Tuning without fooling ourselves.** Tune on some seeds and report on others (18.6).

### 18.2 Non-goals for v0.3

- **Still read-only.** No action is carried out. The code that would carry one out doesn't exist
  until v0.4, and a test checks that the shadow package imports no cloud client.
- No user logs collected and no telemetry. Real public datasets are used only if their licence
  allows it (18.6).
- No machine learning, no live polling and no web UI.

### 18.3 Policy file

```yaml
version: 1
mode: shadow                      # v0.3 refuses anything else
ratify_window: 15m                # v0.4: time a human has to veto before the action lands
caps: {per_hour: 3, per_day: 10}  # stop if Reflex wants to act more often than this
never:                            # never contained automatically, whatever fires
  principals: ["arn:aws:iam::111111111111:role/break-glass"]
  credentials: []
networks:                         # known-good places, by CIDR, used by the detectors too
  - name: ci-runners
    cidrs: ["198.51.100.0/26"]
    principals: ["arn:aws:iam::111111111111:user/ci-*"]
policies:
  - name: decoys-and-known-leaks
    when: {detectors: [RFX-S-001, RFX-S-002]}
    do: aws.deactivate_access_key
  - name: burst-from-new-place
    when: {detectors: [RFX-S-003], min_severity: high}
    do: aws.deny_all_inline
suppress:
  - detector: RFX-S-005
    principal: "arn:aws:iam::111111111111:user/ml-*"
    until: 2027-01-31             # required: suppressions expire
    reason: "ML team starting on Bedrock, ticket SEC-123"
```

- `reflex policy check FILE` validates a file and explains every error by line and key.
- Unknown keys, a past `until`, a suppression without a `reason`, an action that doesn't
  match the alert's provider, and any mode other than `shadow` are all refused.
- `networks` makes the detectors CIDR-aware. This covers runner pools and egress ranges that
  change address. A match makes a network "known", but it never silences honey or known-leak
  alerts.

### 18.4 Action catalog (`catalogs/actions.yaml`, data only in v0.3)

Each action has:
- a provider and tier: **1** is reversible and v0.4 may do it on its own; **2** is irreversible
  and needs a human;
- the API call v0.4 would make and how it's undone;
- the permission it needs;
- what it usually breaks.

| Action | Tier | v0.4 call **(verify)** | Undo |
|---|---|---|---|
| `aws.deactivate_access_key` | 1 | `iam:UpdateAccessKey` with `Status=Inactive` | the same call with `Active` |
| `aws.deny_all_inline` | 1 | `iam:PutUserPolicy` with an explicit deny on `*` | `iam:DeleteUserPolicy` |
| `aws.revoke_role_sessions` | 1 | `iam:PutRolePolicy` denying tokens issued before now (`aws:TokenIssueTime`) | `iam:DeleteRolePolicy` |
| `entra.disable_service_principal` | 1 | Graph `PATCH /servicePrincipals/{id}` with `accountEnabled: false` | the same call with `true` |
| `entra.remove_client_secret` | 2 | Graph `POST /applications/{id}/removePassword` | none: issue a new secret |
| `github.revoke_token` | 2 | the fine-grained grant revoke, or `POST /credentials/revoke` | none |

GitHub has no reversible action, so GitHub policies can only end in a Tier 2 decision:
"would have asked a human".

### 18.5 Shapes and outputs

- `Decision`:
  - policy, alert ID, credential, principal and action;
  - tier;
  - outcome: `would_act`, `would_ask` (Tier 2), `blocked_by_never_list`, `capped` or
    `suppressed`;
  - log time it would have fired, and the time after the ratify window;
  - blast radius: days used in the last 30, services, last benign use, and whether it looks like
    CI or a person.
- `reflex shadow <logs…> --policy reflex.yaml [--honey …] [--leaks …]` writes `decisions.jsonl`
  and `shadow.md`, alongside Sense's outputs. Exit code 0. Shadow measures; it doesn't alert.
- `reflex corpus generate --seed N --days 30 --out DIR` writes a synthetic organisation and a
  `labels.jsonl` saying which events are the injected attacks.
- `reflex corpus score DIR --policy …` prints the false-positive table for one corpus.

### 18.6 The corpus, and keeping the measurement honest

**Archetypes.** Each corpus has 40 to 80 credentials drawn from the types below, with seeded
randomness in counts, times and networks:

| Credential type | Innocent behaviour included |
|---|---|
| CI keys and per-run OIDC sessions | Fast deploy bursts. Hosted runners come from a changing pool of addresses within a range. |
| People | Office, home, VPN and travel; a CLI upgrade that changes the user agent; human speed. |
| Nightly and weekly jobs | Fast runs; a job moved to a new host halfway through the month. |
| SaaS integrations | Fixed egress addresses; a vendor changing its egress range. |
| Bedrock apps | Steady model use; **a team starting on Bedrock for the first time.** |
| Entra apps | Two egress addresses; secret rotation; a new region added. |
| GitHub bots and people | Release bots; developers on laptops. |

**Attacks.** The six v0.2 scenarios are re-timed and injected into randomly chosen credentials.
Two new variants are added:
- a slow attacker who stays under the burst rule;
- an attacker working from inside a known cloud range.

The labels record the attack events. Some attacks are expected to be missed, and the results
say so rather than hiding it.

**Honesty rules:**
1. The archetypes are frozen in H1, before any tuning.
2. Seeds 1 to 5 are for tuning. Seeds 101 to 110 are held out, and results are reported only
   on those. Changing a detector after looking at held-out results counts as tuning: the
   results doc says so, and the next 10 seeds become the held-out set.
3. Each false positive is listed with its cause, and either fixed (with the fix named) or
   accepted (with the reason).
4. A public real CloudTrail dataset (for example the flaws.cloud logs) is used as a second,
   real-world corpus **only if its licence allows it** **(verify)**. Nothing is committed if it
   doesn't; the script downloads it and the user runs it.

### 18.7 Milestones

| # | Milestone | Build | Done when |
|---|---|---|---|
| **H1** | Synthetic organisation | Archetypes, `reflex corpus generate`, attack injection, `labels.jsonl`, the "before tuning" false-positive table with v0.2's detectors on the held-out seeds | Same seed gives identical bytes; Sense runs on a 30-day corpus in under 60 s; the "before" table is committed |
| **H2** | Policy language | Policy schema and `reflex policy check`; never-list, caps, ratify window and suppressions; CIDR `networks` passed to the detectors; `catalogs/actions.yaml` with tiers | Every invalid example in `docs/policies.md` is refused with a clear message (tests); CIDR networks change detector results as expected |
| **H3** | Shadow engine | `reflex shadow`, `Decision`, blast radius from the baseline, `decisions.jsonl`, `shadow.md`, guard order (suppress, then never-list, then caps); a test that the shadow package imports no cloud client | Each v0.2 attack fixture yields its expected decision; a never-listed credential is never `would_act` |
| **H4** | Measure and gate | Tune on seeds 1 to 5; score held-out seeds 101 to 110; `reflex corpus score`; `docs/results-v0.3.md` with the before and after tables; `docs/policies.md`; release notes draft | v0.3 gate passes in CI |

### 18.8 v0.3 release gate (held-out seeds 101 to 110, default policy pack)

Seeds 101 to 110 became tuning data in H4 under rule 2 of 18.6, so the gate runs on seeds 111
to 120. `docs/results-v0.3.md` says why.

| Gate | Target |
|---|---|
| **Recall** | Every injected v0.2-style attack raises its alert. Recall on the two new variants is reported, with no target. |
| **Wrong containment** | **0** `would_act` decisions on benign credentials |
| **Alert false positives** | At most **1 per 100 benign credential-days** overall, reported per detector with its denominator |
| **Explained** | Every false positive is listed with its cause and marked fixed or accepted |
| **Time to contain** (log time) | Reported for each attack: first attacker event to `would_act`, with and without the ratify window |
| **Guards** | Never-list, caps and expired suppressions are each proven in tests |
| **Still read-only** | No cloud calls from `sense`, `shadow` or `corpus` (enforced in tests) |
| **Secret hygiene** | Unchanged from v0.2 |

### 18.9 How to talk about v0.3

"Before Reflex is allowed to switch off a key, it has to show its working. Shadow runs the
response rules over a month of realistic activity for dozens of credentials, including people
travelling, CI changing address and a team trying Bedrock for the first time. It publishes how
often it would have locked out the wrong credential: zero, measured on data it wasn't tuned on."

---

## 19. v0.4 React

**One line:** Reflex takes the reversible containment actions that shadow mode measured, on its
own, inside the same guards, and every action it takes can be undone with one command.

v0.3 showed that the default policy would have switched off no benign credential on held-out
data. v0.4 lets that policy act. That is the first time Reflex changes anything in a cloud
account, so the rails come first (R1). Each action is built with its undo, its before-state
and its permission (R2, R3), and the whole loop is proven end to end (R4).

**No sandbox yet.** The author has no AWS, Entra or GitHub test account. v0.4 is built and
tested **offline** against stubbed APIs (botocore `Stubber`, `httpx.MockTransport`). No code in
this repository runs against a real account in CI or by default. The release notes say v0.4 has
not been run against a real account, and the live rows of the gate say "not measured", until a
lab exists (ADR-0003).

### 19.1 Goals

1. **Tier 1 actions, carried out:** `aws.deactivate_access_key`, `aws.deny_all_inline`,
   `aws.revoke_role_sessions` and `entra.disable_service_principal`. Tier 2 actions
   (`entra.remove_client_secret`, `github.revoke_token`) are never automatic. Reflex prints
   the exact command for a human and records `would_ask`.
2. **The ratify window is a queue.** `reflex react` turns each `would_act` decision into a
   **pending action**, due at `lands_at`. A human can `reflex veto ID` or `reflex approve ID`
   (act now). A scheduled `reflex react --apply-due` carries out what is due. No daemon is
   needed: cron or a CI schedule runs it.
3. **Undo.** `reflex undo ACTION_ID` restores the recorded before-state with the action's undo
   call, then checks that it took.
4. **Guards re-checked at the moment of acting**, not only when the decision was made:
   - the policy says `mode: react`;
   - the target account or tenant is listed in the policy's `scope`;
   - the never-list;
   - caps, counted from the action ledger;
   - a kill switch: a `STOP` file in the state folder, or `REFLEX_STOP=1`;
   - `--execute` on the command line. Without it, every run is a dry run.
5. **Writes by construction.**
   - A separate **write allowlist** in `safety.py` holds exactly the Tier 1 calls and their
     undo calls, and nothing else.
   - Only the new `react/` package may build a write-capable client. A test checks that no
     other package imports it.
   - Every write reads the current state first (idempotent: a key already inactive is a no-op),
     and reads it again afterwards to verify.
6. **An action ledger.** Every read and write an action makes goes into a hash-chained
   `ledger.jsonl`, the same ledger v0.1 case folders use, with digests only. Each action's own
   record in `actions.json` keeps its before and after state.
7. **Least privilege.** A separate `ReflexContain` role and app registration hold only the Tier 1
   and undo permissions. They are documented in `docs/permissions.md`, apart from the read-only
   `ReflexReadOnly`.

### 19.2 Non-goals for v0.4

- No automatic Tier 2 action, and no automatic GitHub action at all: GitHub has no reversible
  one.
- No live polling, streaming or daemon. Reflex is still run on exported logs, on a schedule.
- No rotation or proof that a credential is dead (v0.5 Heal).
- No web UI and no chat-ops integration.

### 19.3 Policy additions

```yaml
version: 1
mode: react                       # shadow stays the default; react needs scope
scope:                            # Reflex refuses to act anywhere not listed
  aws_accounts: ["111111111111"]
  entra_tenants: ["00000000-0000-4000-8000-000000000001"]
ratify_window: 15m
caps: {per_hour: 3, per_day: 10}
never:
  principals: ["arn:aws:iam::111111111111:role/ReflexContain", "*break-glass*"]
```

- `mode: react` without `scope` is refused.
- Reflex's own roles must be on the never-list. `reflex policy check` refuses a react policy
  that leaves them off.
- `reflex policy check` prints the Tier 1 actions the policy can take, and where.

### 19.4 Shapes and outputs

- `PendingAction`:
  - an ID (`RFX-X-` and 10 hex characters), the decision and alert behind it, the action and
    its target (account or tenant, user, role, key or service principal);
  - `status`: `pending`, `vetoed`, `applied`, `noop`, `failed` or `undone`;
  - `due_at`, `applied_at` and `undone_at`;
  - `before` and `after` state, and the undo call.
- A state folder (`--state`, default `.reflex/`) holds `actions.json` (every action and its
  status), `ledger.jsonl` (hash-chained) and the optional `STOP` file.
- `reflex react <logs…> --policy FILE --state DIR [--execute]` runs Sense, decides, and queues.
  `--apply-due` applies due actions. `reflex veto`, `reflex approve` and `reflex undo` take an
  action ID. `reflex actions` lists the queue and the ledger.
- Exit codes: 0 when nothing failed; 6 when an action failed or a guard refused one.

*Built (R1, R2), where it differs from the plan above:*
- An action falls due once the ratify window has passed **on the clock**, counted from when it
  was queued, not at the log-time `lands_at`. Replaying old logs could otherwise make
  everything due at once and skip the human window.
- A guard's refusal is either for good (outside scope, on the never-list, an unresolved
  target, Tier 2: status `refused`), or for now (dry run, kill switch, caps: the action stays
  `pending`).
- `reflex actions --stop` and `--resume` work the kill switch.
- An Entra action's tenant comes only from `--entra-tenant`, never from the scope. An app ID is
  the same in every tenant, so a guess could switch off the app where nothing happened.
  TODO: read `resourceTenantId` from the sign-in records instead.

### 19.5 API calls (checked against vendor docs on 2026-12-12)

| Action | Call | Undo | Permission |
|---|---|---|---|
| `aws.deactivate_access_key` | IAM `UpdateAccessKey` with `AccessKeyId`, `UserName` and `Status=Inactive` | the same call with `Status=Active` | `iam:UpdateAccessKey` |
| `aws.deny_all_inline` | IAM `PutUserPolicy`: `UserName`, `PolicyName` `ReflexDenyAll`, deny `*` on `*` | `DeleteUserPolicy` for `ReflexDenyAll` | `iam:PutUserPolicy`, `iam:DeleteUserPolicy` |
| `aws.revoke_role_sessions` | IAM `PutRolePolicy`: `RoleName`, `PolicyName` `AWSRevokeOlderSessions`, deny `*` on `*` when `aws:TokenIssueTime` is `DateLessThan` now | `DeleteRolePolicy` for that policy name | `iam:PutRolePolicy`, `iam:DeleteRolePolicy` |
| `entra.disable_service_principal` | Graph `PATCH /v1.0/servicePrincipals/{id}` with `{"accountEnabled": false}`, expecting 204 | the same call with `true` | `Application.ReadWrite.All`; `Application.ReadWrite.OwnedBy` is least-privileged, but only for apps Reflex owns |

Sources:
- AWS IAM API reference: `UpdateAccessKey`, `PutUserPolicy`, `DeleteUserPolicy`,
  `PutRolePolicy`.
- AWS IAM User Guide, "Revoking IAM role temporary security credentials". The console names
  the policy `AWSRevokeOlderSessions` and sets the time slightly in the future to allow for
  propagation.
- Microsoft Graph v1.0, "Update servicePrincipal".

`UserName` is always passed, so the call never falls back to the signing identity.
`aws.revoke_role_sessions` doesn't apply to service-linked roles (`UnmodifiableEntity`).

### 19.6 Milestones

| # | Milestone | Build | Done when |
|---|---|---|---|
| **R1** | Write rails | `mode: react` and `scope` in policies; the write allowlist and its botocore and HTTP guards; `react/` package; kill switch; `PendingAction`, the state folder and the hash-chained ledger; `reflex react` that queues and dry-runs; ADR-0004 and a AGENTS.md rule update | No write is possible without `mode: react`, a matching `scope` and `--execute`, and the kill switch stops everything (tests). The ledger chain verifies and detects tampering. Writes outside the allowlist raise before sending. |
| **R2** | AWS actions | The three AWS Tier 1 actions: before-state read, idempotency, verify-after, undo; the `ReflexContain` policy in `docs/permissions.md` | Each action and its undo round-trip on stubbed IAM with exactly the documented parameters. A failure is recorded and never retried blindly. A no-op is recorded as `noop`. |
| **R3** | Entra action and the queue | `entra.disable_service_principal` and its undo; `--apply-due`, `veto`, `approve`, `undo`, `actions` | A veto before `due_at` prevents the action. A due action applies exactly once across repeated runs. Undo restores the before-state. A stopped run applies nothing. |
| **R4** | Gate | End to end on the v0.2 attack fixtures with fake clients; `docs/react.md`; results and release notes draft | v0.4 gate passes in CI. |

### 19.7 v0.4 release gate

| Gate | Target |
|---|---|
| **Contain** | Each v0.2 AWS and Entra attack fixture ends with the expected Tier 1 action applied to the fake account. GitHub ends in `would_ask` with a printed command. |
| **Time to contain** (log time) | Reported for each attack: first attacker event to applied, with the ratify window and with `approve`. |
| **No harm on benign data** | The benign fixtures and held-out corpus seeds 111 to 120 produce **0** applied actions. |
| **Undo** | Every applied action in the gate run is undone, and the fake account's state equals its state before. |
| **Guards** | Scope, never-list, caps, kill switch, veto and dry-run are each proven in tests. |
| **Writes only on the list** | Every call the fakes received is on the write or read allowlist; any other call raises before sending. |
| **Secret hygiene** | Unchanged: no secret in the ledger, queue, logs or reports. |
| **Live** | Not measured until a lab exists. The release notes say so. |

---

## 20. v0.5 Heal

**One line:** after containment, Reflex walks the owner through replacing the credential, then
proves the old one is dead: retested and refused by the provider, gone from its inventory, and
unused in the logs.

Containment (v0.4) switches a credential off. It doesn't fix anything. The key still exists,
everything that used it is now broken, and the same kind of key will leak again. v0.5 Heal
covers the rest:
- a rotation playbook built from who actually used the credential;
- proof that the old credential is dead;
- a migration path to short-lived credentials;
- a running list of the revocation debt still open.

**Heal is read-only.** Reflex never creates a credential, never sees a new secret, and never
deletes anything. Every create, deploy and delete is a printed command that a human runs. Reflex
verifies each step from read-only sources. The one call made *with* the old secret is the
prove-dead retest. It runs only with `--probe` (ADR-0001 rule 4), is recorded in the ledger, and
carries Reflex's user agent. v0.5 adds no write permission and no new ADR beyond extending the
probe to Entra's token endpoint (20.5).

**No sandbox yet.** As for v0.4: built and tested offline against stubbed APIs and fixtures;
live rows say "not measured" until a lab exists.

### 20.1 Goals

1. **Prove dead (`reflex heal verify`).** For one credential, gather three independent
   pieces of evidence and grade the result:
   - **Retest** (`--probe` only): the provider refuses the old secret.
   - **Inventory**: the provider no longer lists it as usable. AWS: the key is gone from
     `ListAccessKeys`, or `Inactive`. Entra: its `keyId` is gone from the app's
     `passwordCredentials`, or expired. GitHub: the token is expired or revoked.
   - **Logs**: no successful use since the cut-over. Failed attempts are reported separately:
     someone is still trying the old secret.

   Grades:
   - **Confirmed dead**: retest refused and inventory gone or inactive. *Built (L1):* also
     when the provider keeps no inventory a responder can read for that kind (GitHub classic
     tokens), so GitHub's own refusal can confirm. A missing inventory source still gives
     Possible.
   - **Possible**: only one of the two, or no retest without `--probe`.
   - **Unknown**: the source was missing.
   - **ALIVE**: the provider accepted the old secret. This is a critical finding, never a
     grade to round down.
2. **Rotation playbook (`reflex heal plan`).** From the logs, list the credential's
   **consumers**: distinct hosts or networks, user agents, CI runners, repositories and Entra
   resources that used it in the baseline. Then write an ordered playbook:
   - contain (link the v0.4 action, if any);
   - create the replacement (or migrate, see goal 3);
   - deploy it to each consumer;
   - watch until every consumer has switched;
   - delete the old credential;
   - prove dead.

   Each step has its printed command and the read-only check that shows it is done.
3. **Short-lived migration.** For each consumer, recommend the replacement that removes the
   long-lived secret, with the exact configuration:
   - **GitHub Actions to AWS:** an IAM OIDC provider for
     `https://token.actions.githubusercontent.com`, audience `sts.amazonaws.com`, and a role
     trust policy conditioned on `token.actions.githubusercontent.com:sub` and `:aud`.
   - **GitHub Actions to Entra:** a federated identity credential with that issuer, audience
     `api://AzureADTokenExchange`, and the repository's subject.
   - **Servers outside AWS:** IAM Roles Anywhere (trust anchor, profile, role,
     `aws_signing_helper`).
   - **Anything else:** "keep a long-lived secret, rotate it on a schedule", stated as a
     recommendation, never a silent default.

   *Built (L3):* GitHub Actions is recognised from the agent (`ci/github-actions`) or from
   policy networks named with "GitHub". Entra sign-ins carry no user agent, so only the
   network names can mark an Entra consumer. A server is a non-desktop tool seen from one
   address, or from addresses used one after another. The doc check corrected two printed
   steps: GitHub pins `aws-actions/configure-aws-credentials` to a commit SHA rather than a
   version tag, and documents no URL for the classic token page, only its menu path.
4. **Revocation debt (`reflex debt`).** One page (Markdown and HTML) of everything left open,
   oldest first:
   - contained credentials not yet proven dead;
   - keys left `Inactive` instead of deleted;
   - Explain children not yet cleaned up;
   - secrets past the organisation's maximum age;
   - long-lived credentials with a short-lived path available.

   It is built from v0.4's state folder, v0.1 case folders, Heal's own state and read-only
   inventory calls.

   *Built (L4):* `reflex debt` reads files only; the inventory calls happen in `reflex heal
   status`, which records what it finds in `heal.json`. A stolen role session isn't retested:
   its action is a policy on the role and the session expires on its own, so debt lists the
   policy left in place instead. Containment policies (`AWSRevokeOlderSessions`,
   `ReflexDenyAll`) are their own debt item, closed by `reflex undo`.
5. **Progress that survives runs.** `reflex heal status` re-checks every open step read-only
   and updates `heal.json`. The hash-chained ledger records every check and probe.

### 20.2 Non-goals for v0.5

- No write of any kind: no create, deploy, delete or secret-store call. A later version may add
  human-confirmed deletes, with its own ADR.
- No new detectors, and no change to Sense, Shadow or React decisions.
- No live polling or daemon. `reflex heal status` is run by hand or on a schedule.
- No web UI. `reflex debt` writes static files.

### 20.3 How consumers are found

- **AWS keys:** distinct `(source network, user agent family)` pairs in the baseline.
  - Known networks from the policy file name them, for example "GitHub-hosted runners".
  - An unlisted address is reported as an address, never guessed.
  - CloudTrail never names the machine, so a consumer is graded **Possible** unless a network
    or agent family identifies it.
- **Entra secrets:** distinct sign-in IP addresses and resources per `keyId`. Graph sign-ins
  may not name the exact secret. When they don't, the consumers are the whole app's (as in
  Explain).
- **GitHub tokens:** repositories and the actor from the audit log. Git events are absent from
  audit log search, so clones and pushes are always a gap (as in Explain).
- *Built (L2):* AWS and GitHub consumers are grouped by agent family alone, with their
  networks listed, rather than one consumer per (network, family) pair: a person moving
  between office, home and VPN is one consumer to update, not three. Several unnamed
  addresses make it Possible. Entra consumers are grouped by resource. Consumers come from
  events before `--until`; without it Reflex warns that an attacker would be listed. Entra
  needs `--key-id`, since sign-ins name the secret by keyId. GitHub has no contain step
  (revoking is the delete), and its create and delete checks come from the audit log and the
  retest.
- **The corpus:** it gets a consumer label for each credential, so consumer-finding can be
  measured. The generated log streams stay byte-identical, so v0.3 results still hold. Bump
  `GENERATOR_VERSION`.

### 20.4 Shapes and outputs

- `heal/<credential fingerprint>/` holds:
  - `heal.json`: the playbook, step states and evidence;
  - `playbook.md`: the printed commands and checks;
  - `ledger.jsonl`.
- `ProveDead`:
  - the grade;
  - each piece of evidence, with its source, time and result;
  - the retest's provider error code, never the response body.
- `reflex heal plan <logs…> --credential KEY_ID|--stdin [--policy FILE]` writes the playbook.
- `reflex heal verify --credential KEY_ID [--stdin --probe]` runs prove-dead.
- `reflex heal status` re-checks every open step.
- `reflex debt [--state .reflex] [--cases cases/] [--heal heal/] [--max-age 90d]` writes
  `debt.md` and `debt.html`.
- Exit codes:
  - 0: nothing open;
  - 5: debt or open steps remain;
  - 7: the old credential is **ALIVE**.

### 20.5 API calls (checked against vendor docs on 2026-12-12)

All read-only. The retest is the only call made with the old secret.

| Use | Call | Notes |
|---|---|---|
| AWS retest | STS `GetCallerIdentity` signed with the old key | Needs no permission. The common errors page lists `UnrecognizedClientException` (403) for a key "not in our records". TODO(verify): the exact code for an inactive and a deleted key (often seen as `InvalidClientTokenId`); any auth error is graded "refused", anything else Unknown. |
| AWS inventory | IAM `ListAccessKeys`, `GetAccessKeyLastUsed` | `GetAccessKeyLastUsed` returns `AccessKeyLastUsed` {`LastUsedDate`, `ServiceName`, `Region`} and `UserName`. `LastUsedDate` is null if never used. The docs give no lag figure, so it is evidence, never proof. |
| AWS delete (printed) | `aws iam delete-access-key --user-name U --access-key-id K` | DeleteAccessKey takes `AccessKeyId` and optional `UserName`; always pass both. Two keys per user at most, so rotation creates the new one first. |
| Entra retest | `POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token`, `grant_type=client_credentials` | `AADSTS7000215` invalid secret, `AADSTS7000222` expired, `AADSTS7000112` application disabled. TODO(verify): the codes' wording on the live page. If the secret still works, the returned token is dropped unread and the grade is ALIVE. |
| Entra inventory | Graph application `passwordCredentials` (`keyId`, `hint`, `startDateTime`, `endDateTime`, `displayName`) | TODO(verify): `GET /applications(appId='{appId}')?$select=passwordCredentials` on the alternate key. |
| Entra delete (printed) | `az ad app credential delete --id <appId> --key-id <keyId>` | Checked for v0.4. |
| GitHub retest | `GET /user` with the old token | 401 refused. A token without the user scope still gets 200, so 200 means ALIVE. |
| GitHub inventory | `GET /orgs/{org}/personal-access-tokens`: `token_expired`, `token_expires_at`, `token_last_used_at` | The docs say only GitHub Apps can use this endpoint. v0.1 calls it with an org owner's token. TODO(verify): check v0.1's use in L1, and fix or document it. |
| Migration: GitHub to AWS | IAM OIDC provider `https://token.actions.githubusercontent.com`, audience `sts.amazonaws.com`, conditions on `token.actions.githubusercontent.com:sub` and `:aud` | Subjects such as `repo:ORG/REPO:ref:refs/heads/BRANCH` or `repo:ORG/REPO:environment:NAME`. Repositories created after 2026-07-15, or opted in, use immutable IDs (`repo:ORG@ID/REPO@ID:…`). Reflex can't tell which from logs, so it prints both and says so. |
| Migration: GitHub to Entra | Federated identity credential: issuer `https://token.actions.githubusercontent.com`, audience `api://AzureADTokenExchange`, subject as above | No wildcards. A wrong subject is accepted at creation and only fails at token exchange, so the playbook says to test it. 20 per application. |
| Migration: servers to AWS | IAM Roles Anywhere: trust anchor, profile, role; `aws_signing_helper credential-process` | |

Sources:
- AWS STS API reference (`GetCallerIdentity`, Common Errors).
- AWS IAM API reference (`GetAccessKeyLastUsed`, `AccessKeyLastUsed`, `DeleteAccessKey`,
  `CreateAccessKey`) and the IAM User Guide (access keys).
- IAM Roles Anywhere User Guide (introduction, credential helper).
- GitHub docs: "Configuring OpenID Connect in Amazon Web Services"; REST "Users" and
  "Personal access tokens" (orgs).
- Microsoft identity platform: client credentials flow, and AADSTS error codes.
- Microsoft Graph `passwordCredential`.
- Entra workload identity federation: "Create a trust".

### 20.6 Milestones

| # | Milestone | Build | Done when |
|---|---|---|---|
| **L1** | Prove dead | `reflex heal verify`: the three retests behind `--probe` (STS, the Entra token endpoint added to the probe allowlist only, GitHub `GET /user`); inventory reads; log evidence; grading; ALIVE as exit 7; settle the GitHub org token list question | For each provider, a stubbed credential in each state (alive, inactive or disabled, deleted or expired, source missing) gets the right grade. An accepted retest is always ALIVE. A returned Entra token never reaches any output. No retest without `--probe`. |
| **L2** | Rotation playbook | Consumers from the logs; corpus consumer labels; the playbook and `heal.json`; `reflex heal plan` and `status`; printed commands | On the v0.2 fixtures, every consumer in the fixture is listed. On held-out seeds 111 to 120, consumer recall and precision are reported against the labels. `status` marks a step done only from evidence. |
| **L3** | Short-lived migration | Recommendations per consumer, with the exact configuration from 20.5 | Each recommendation's JSON parses and uses only the documented keys. GitHub-hosted consumers get OIDC, servers outside AWS get Roles Anywhere, and the rest get "rotate on a schedule". |
| **L4** | Revocation debt and gate | `reflex debt` (Markdown and HTML); `docs/heal.md`; results; release notes draft | v0.5 gate passes in CI. |

### 20.7 v0.5 release gate

| Gate | Target |
|---|---|
| **Prove dead** | On fixtures in every state, each grade is right, and an old credential that still works is ALIVE every time (0 false "dead"). |
| **Retest refused** | The showcase: for each v0.2 attack credential, after its v0.4 action and a stubbed delete, `heal verify --probe` reports "retested and refused". |
| **Consumers** | On the v0.2 fixtures, 100% of consumers are found. On held-out seeds 111 to 120, recall and precision are published with their denominators. |
| **Debt** | `reflex debt` lists every open item from the v0.4 gate run, oldest first, and nothing that is closed. |
| **Read-only** | No Heal code path can make a write call (tests). The only calls made with the old secret are the three retests, each behind `--probe` and in the ledger. |
| **Secret hygiene** | Unchanged, plus: a token returned by a successful Entra retest never reaches any file, log or report. |
| **Live** | Not measured until a lab exists. The release notes say so. |

---

## 21. v1.0 The Race

**One line:** an emulated agentic attacker races Reflex from the moment a credential leaks. The
result says, in minutes and in attacker steps, how far the attacker got before the credential
went dark, and publishes every race Reflex lost.

Every version so far answers one question on its own: can Reflex explain, detect, decide,
contain, heal. The race asks the question a defender cares about: **does it all happen fast
enough?** AI-driven attackers chain steps in seconds. Logs arrive minutes later. Containment
waits for its ratify window. The race puts those clocks on one timeline.

**The race is a simulation, and says so.** There is still no sandbox (v0.4, v0.5). The attacker
acts against an in-memory world. Each action becomes a log record in exactly the formats Sense
already reads, and reaches Reflex after a delivery delay. Reflex runs its real pipeline on what
has arrived: the Sense detectors, the policy, Shadow's decisions, React's queue, guards and
executors. Its containment changes the same in-memory world through the same allowlists. Nothing
makes a network call. Live rows say "not measured" until a lab exists.

### 21.1 Goals

1. **Race engine (`reflex race run`).** A simulated clock and five parts:
   - **World:** the cloud state the attacker and Reflex share: access key status, inline
     policies, role sessions, service principals, Entra secrets and GitHub tokens. Containment
     changes reach it through React's real executors and the fakes behind the containment
     allowlist, and take effect after a propagation delay.
   - **Attacker:** a scripted plan (21.3) that asks the world whether each call works, and
     writes the log record either way.
   - **Delivery:** each record becomes readable by Reflex after a delay drawn from that log
     source's delay model (21.4).
   - **Reflex:** every poll interval (default 1 minute), Sense runs over everything delivered
     so far, against a baseline learned from the weeks before the leak. Then `decide`, then
     `enqueue` and `apply_due` with `--execute`. A simulated on-call person may approve
     actions or carry out the ones Reflex only asks for (21.5).
   - **Recorder:** `race.json`, every event on one clock.

   Same inputs and seed, same bytes.
2. **Attackers.** Emulated agentic attackers, written here as short plans that emit records
   into the simulation, never real tooling (AGENTS.md). "Agentic" means two things: it chains
   steps at machine speed, and it adapts. When a call is refused, it switches to a credential
   it made earlier. Four profiles, each at two speeds:
   - `aws-smash`: a leaked IAM user key. It enumerates IAM, S3, EC2 and Secrets Manager across
     regions, creates a second access key, assumes a reachable role, and reads secrets
     through the role session.
   - `aws-llmjack`: a leaked IAM user key. It checks Bedrock model access and the
     invocation-logging setting, then runs inference.
   - `entra-app`: a leaked Entra client secret. It signs in from new networks and keeps
     signing in.
   - `github-pat`: a leaked classic token. It enumerates and clones repositories.

   Speeds: `agentic` (2 to 20 seconds between steps) and `human` (30 seconds to 5 minutes).
3. **Contenders.** The same attack against each Reflex setup:
   - `unopposed`: no Reflex. How far the attacker gets.
   - `shadow`: detect and decide, change nothing. When Reflex would have acted.
   - `react-15m`: the example policy as shipped (15 minute ratify window).
   - `react-5m`: the same, with a 5 minute window.
   - `react-oncall`: the same, plus a simulated on-call person who answers an alert after a
     set delay.
4. **Benchmark (`reflex race bench`).** The whole matrix (profiles × speeds × contenders) on
   held-out seeds 111 to 120, plus a sensitivity sweep over log delay and propagation. Also
   the cost side: the same loop with `react` on, run over benign corpus traffic, counts every
   action applied to a credential that was never attacked.
5. **Replay (`race.html`).** One self-contained page per race. Two lanes share one clock:
   attacker steps (worked or refused), and Reflex (log delivered, alert, queued, applied, dark).
   The gap between an action and its log arriving is drawn, not hidden. It plays and scrubs
   like a video, and nothing loads from the network.
6. **Write-up (`docs/race.md`).** The method, every assumption with its source or its
   TODO(verify), the results with denominators, and the races Reflex lost and why.

### 21.2 Non-goals for v1.0

- **No network, ever, in the race.** The attacker never leaves the simulation. It writes
  records with documentation addresses (203.0.113.0/24 for itself) and account 111111111111.
- **No comparison with other products.** The race measures Reflex against the clock.
- **No live race.** Not until a lab exists. The page and the write-up both say it is
  simulated.
- **No new containment action.** v1.0 races the v0.4 actions as they are. A gap the race finds
  is published. A fix that needs a new action waits for a later version.

### 21.3 Attacker plans

A plan is a list of steps. Each step has a stage (`recon`, `persistence`, `escalation`,
`objective`), the credential it uses, the calls it makes, and what it does when refused.
Before each call the world answers one question: does this credential work right now? The
attacker writes the record either way: refused calls are logged as refused, with
`AccessDenied` for AWS, a failed sign-in for Entra, and nothing for GitHub, whose audit log
has no refused API calls.

Adapting: when its working credential is refused, the attacker tries each credential it has
created, newest first. It stops when none works, or when its plan ends.

Every random choice comes from the race's seed.

### 21.4 Delays (sources checked 2026-12-14)

| Delay | Default | Source |
|---|---|---|
| CloudTrail record delivered | lognormal, mean 5 min, clipped to 1–15 min | AWS: "CloudTrail typically delivers logs within an average of about 5 minutes of an API call. This time is not guaranteed." |
| Entra sign-in record delivered | the same as CloudTrail, as an assumption | TODO(verify): Microsoft's latency reference page has moved; find its sign-in figure |
| GitHub audit log event delivered | the same, as an assumption | TODO(verify): GitHub documents no figure for the audit log API or streaming |
| AWS containment takes effect | 30 s | TODO(verify): IAM says changes "take time to become visible" and gives no figure |
| Entra and GitHub containment takes effect | 30 s | TODO(verify): no figure found |
| Reflex poll interval | 1 min | a setting |
| On-call answers an alert | 30 min | an assumption; swept in the benchmark |

Every assumption is a flag on `reflex race run`. The benchmark sweeps log delay over 1, 5 and
15 minutes, and propagation over 0, 30 seconds and 5 minutes, and publishes each.

World rules the race assumes (each TODO(verify) where AWS doesn't say it outright):
- A key works only while it is `Active` and its user carries no Reflex deny policy.
- A role session keeps working after the key that made it is switched off. Only the role's
  revoke policy, `aws:TokenIssueTime`, ends it. This is AWS's documented way to revoke role
  sessions. TODO(verify): whether switching off the parent key ends sessions made from it.
- An Entra secret works while the app's service principal is enabled and the secret is still
  listed. A GitHub token works until it is revoked.

### 21.5 Scoring

For each race, t0 is the attacker's first call.
- **Time to alert:** the poll at which Reflex first raised an alert on an attacker credential.
- **Time to contain:** the time the first containment action was applied.
- **Time to dark:** the time from which no attacker credential works.
- **Attacker progress:** the steps that worked, and the furthest stage reached
  (`recon` < `persistence` < `escalation` < `objective`).
- **Survived:** an attacker credential still works when the race ends (default: 6 hours after
  t0).

**Reflex wins a race** when the attacker never reaches `objective` and nothing survives.
Otherwise the attacker wins, and the results say which step it got to and why: no detector
fired, the window was too long, Reflex could only ask, or a credential it made was never
contained.

### 21.6 Milestones

| # | Milestone | Build | Done when |
|---|---|---|---|
| **T1** | Race engine | `race/` package: clock, world, delivery, the Reflex loop over the real pipeline, the recorder; `reflex race run` with a minimal attacker; `race.json` | Same seed, same bytes. A minimal burst is detected and contained, and every containment call passes the allowlist. The race package can't reach a network (AST test: no boto3, socket or urllib imports; httpx only as React's guarded client on an in-memory transport). |
| **T2** | Attackers | The four plans at two speeds; adapting; stages; ground truth | Unopposed, every plan reaches `objective`. Against each contender the outcome is recorded with its reason. Every record the attacker writes uses documentation addresses and the fake account. |
| **T3** | Benchmark | `reflex race bench`; seeds 111 to 120; sensitivity sweeps; benign cost; `docs/results-v1.0.md` | The results table lists every race with its denominators, including the losses. Benign cost is reported. A small fixed matrix runs in CI and matches its pinned hash. |
| **T4** | Replay, write-up and gate | `race.html`; `docs/race.md`; README; release notes | The v1.0 gate passes in CI. |

T1 note: the race's in-memory IAM and Graph live in `react/simulated.py`, not `race/`. Only React
and `safety.py` may touch the containment allowlist (ADR-0004), and these clients check every
call against it, as a live client's guard does.

T3 notes:
- **Ended.** At agentic speed no contender stops the objective: the attacker reaches it in under a
  minute, and its logs take minutes to arrive. So the results also count races that **ended**,
  where no attacker credential works when the race does.
- **`react-principal`.** The race showed that switching off one credential loses to an attacker
  who made a second. A sixth contender runs the same rules, but switches off the principal
  with actions v0.4 already has: `aws.deny_all_inline` and `entra.disable_service_principal`.
  Its benign cost is published next to the shipped policy's. The shipped example policy is
  unchanged.
- **A Sense fix.** Polling the v0.2 benign fixtures as CloudTrail would deliver them, the race
  switched off a benign CI session: its calls arrived before the AssumeRole that made it. A
  session whose issuing record hasn't arrived is now judged by its role's earlier sessions.
  v0.3's held-out results are unchanged.

### 21.7 v1.0 release gate

| Gate | Target |
|---|---|
| **Deterministic** | The same seed and flags give the same `race.json`, byte for byte, on Linux and Windows. |
| **Sealed** | The race package imports nothing that can reach a network. Every attacker record uses documentation addresses and account 111111111111. |
| **Real pipeline** | The Reflex side calls the same Sense, Shadow and React functions the CLI does. No race-only detector, threshold or shortcut (test). |
| **Honest results** | Every race in the matrix is published, losses included, with its reason. Every delay is either sourced or marked as an assumption, and swept. |
| **Showcase** | `aws-smash` at agentic speed against `react-15m`, with default delays: the replay shows the key going dark and lists exactly what the attacker got first. This is reported as measured, not a target. |
| **Benign cost** | On the v0.2 benign fixtures, the race applies no action. On held-out benign corpus traffic, the count of actions applied is published. |
| **Secret hygiene** | Unchanged. The race holds no real or working secret. |
| **Live** | Not measured until a lab exists. The release notes say so. |

## 22. v2.0 Ahead of the Leak

**One line:** v1.0 proved that a responder reading logs loses the first minute to a fast
attacker. v2.0 moves Reflex ahead of that minute: it acts on the leak report itself, contains
every credential the attacker makes, shrinks what a credential can do before it ever leaks, and
catches the attacker who goes slowly.

The race (section 21) found four losses, each with a cause:

| Loss in v1.0 | Cause | v2.0 answer |
|---|---|---|
| The objective was reached in every race | Logs take minutes; the attacker takes seconds | **Leak watch:** act when the leak is *reported* (GitHub secret scanning, AWS's exposed-key event and quarantine policy), not when it is *used*. And **Shrink**: a credential that can only do what it did last month turns the attacker's objective into denied calls. |
| Keys and secrets the attacker made survived | React contained only what alerted | **Lineage:** containing a credential contains what it made during the incident |
| The Entra secret the attacker added survived | Sense didn't read Entra's audit log | **Lineage** reads the audit log's credential changes |
| Human-paced attacks raised no alert | `RFX-S-003` needs machine speed | **Slow burn:** `RFX-S-008`, a recon sweep at any speed |

v2.0 stays a simulation and fakes, like v0.4 to v1.0: there is still no lab account. Every
number is measured in the race and on the synthetic corpus, and the live rows say "not
measured".

### 22.1 What others do, and what v2.0 takes

Researched 2026-12-14. The full notes, with links, are in `docs/landscape.md`.

| Project or service | What it does | Taken | Left |
|---|---|---|---|
| AWS's own response to exposed keys | When AWS finds a key in a public place, it attaches `AWSCompromisedKeyQuarantineV3` within seconds (Unit 42 measured 10 s), sends the AWS Health event `AWS_RISK_CREDENTIALS_EXPOSED` and opens a support case. The quarantine denies some actions and doesn't switch the key off. | Both as exposure signals for `RFX-S-007`, the earliest signal anyone gets | Treating the quarantine as containment: it isn't |
| `aws-samples/notify-and-remediate-exposed-access-key`, AWSKeyLockdown, GSSAR, KeyNuker | Disable or delete keys that AWS or GitHub reported | Acting on the report, not on use | Deleting keys (not reversible); acting without scope, caps or undo |
| GitHub secret scanning alerts (`GET /orgs/{org}/secret-scanning/alerts`) | Alerts on secrets pushed to the org's repositories | A third scanner format for `RFX-S-002` and `RFX-S-007` (read from a file) | Live polling: needs an org admin and a lab to test against; a later version |
| Elastic, Datadog, Microsoft guidance on Entra | Treat "Update application – Certificates and secrets management" as persistence | Read Entra directory audits for credentials added to apps | |
| IAM Access Analyzer policy generation, Repokid, iamlive | Least privilege from observed activity | **Shrink**: the same idea, computed offline from the logs Reflex already reads, printed for a human to apply | Applying policies (a write Reflex doesn't make); probing permissions live |
| TruffleHog Analyze | Maps a leaked key's permissions by calling APIs with the leaked key | | Using the leaked credential: Reflex uses its own identity (v0.1) |
| Stratus Red Team, Grimoire | Detonate real attack techniques and record their CloudTrail | Each race plan is labelled with the closest Stratus technique, so the plans can be replaced by recorded logs once a lab exists | Real detonation: no lab, and AGENTS.md allows only short emulators |
| Sigma | Vendor-neutral detection rules | **Export:** the detectors that a single-record rule can express, as Sigma | Pretending stateful detectors (baselines, bursts) fit one rule: they don't, and the export says so |
| OCSF | A common schema for findings (Security Hub, Security Lake) | Alerts as OCSF Detection Findings, field names marked to verify | |
| AI-decided response (an n8n workflow) | An LLM decides whether to revoke | | Non-deterministic decisions on containment |

Published timings for a key pushed to public GitHub: first use after 47 seconds (Truffle
Security), about 2 minutes (Orca, 2023), about 5 minutes (Unit 42, 2023). AWS attached its
quarantine policy in 10 seconds in Unit 42's test. These set the race's new delays (22.4).

### 22.2 Goals

1. **Lineage containment.** When React applies an action to a credential, it also queues the
   matching action for every credential that credential made during the incident:
   - AWS: access keys it created (`CreateAccessKey`, already tracked by Sense) are
     deactivated; roles it assumed get their sessions revoked.
   - Entra: a secret added to the app (from the directory audit log) means the app is
     persisted on: the service principal is disabled (Tier 1), because removing one secret
     leaves the other.
   - GitHub: a deploy key or webhook the token created is listed as an ask (Tier 2): removing
     it isn't reversible.

   Children go through the same guards, caps and ratify window. A policy turns it on with
   `follow_children: true`. Entra directory audits become a fourth log format.
2. **Leak watch.** `RFX-S-007`, "credential reported exposed", fires on the report, with no use
   needed:
   - a GitHub secret scanning alert (a file of the API's JSON);
   - an AWS Health `AWS_RISK_CREDENTIALS_EXPOSED` event (a file of EventBridge events);
   - CloudTrail showing AWS attach an `AWSCompromisedKeyQuarantine*` policy.

   A rule may set its own, shorter `ratify_window`. The example policy acts on `RFX-S-007` at
   once: a key reported in public is an incident, and the action is reversible.
3. **Slow burn.** `RFX-S-008`, "recon sweep": a credential calls at least N distinct
   enumeration actions it never called before, within a day, at any speed. Tuned on dev seeds,
   measured on held-out seeds 111 to 120, false alerts published.
4. **Shrink.** `reflex shrink logs/*.json`: for each credential, what it used in the baseline
   window (services, actions, regions), and the least-privilege policy that would allow
   exactly that. Read-only: Reflex prints it, a human applies it. With a Reach case folder,
   it also lists what is granted and unused.
5. **Interop.**
   - `reflex sense export --format sigma`: Sigma rules for the detectors a single-record rule
     can express (`RFX-S-007`'s quarantine-policy signal, the Entra credential-added record).
     A list of the ones it can't, with the reason.
   - `reflex sense --format ocsf`: alerts as OCSF Detection Findings.
6. **Race v2.** Every attack gets two leak routes:
   - `private`: stolen, never reported (v1.0's race).
   - `public`: pushed to a public repository. The exposure report reaches Reflex after a
     delay, and the attacker's first call comes after another.

   Two new contenders: `react-v2` (the v2 example policy) and `react-v2-shrunk` (the same,
   against a world where each credential was shrunk to its baseline). Every race is published
   again, beside v1.0's.

### 22.3 Non-goals for v2.0

- **No live polling.** GitHub alerts and AWS Health events are read from files. Polling needs
  an org admin, a Business support plan for the Health API, and a lab to test against.
- **No new write operation.** Lineage uses v0.4's actions. Shrink prints policies; it never
  applies one.
- **No deletion.** A deploy key or a secret is removed only by a human (Tier 2), as before.
- **No AI in the loop.** Decisions stay rule-based and reproducible.
- **No live race.** Still no lab.

### 22.4 Delays added to the race

| Delay | Default | Source |
|---|---|---|
| Public push to AWS's exposure signal | 10 s | Unit 42 (2023): quarantine policy attached 10 s after the push. One test, so an assumption, swept (10 s, 1 min, 5 min) |
| Exposure signal to Reflex | the log delay | AWS Health reaches EventBridge as an event; CloudTrail as above. TODO(verify): no figure for Health event latency |
| Public push to the attacker's first call | 2 min | Truffle Security 47 s; Orca about 2 min; Unit 42 about 5 min. Swept (45 s, 2 min, 5 min) |

### 22.5 Scoring

As v1.0 (21.5), plus two numbers:
- **contained before first use**: the leaked credential was switched off before the attacker's
  first call (public route only);
- **objective calls denied**: calls the attacker needed that the credential wasn't allowed to
  make (Shrink).

### 22.6 Milestones

| # | Milestone | Build | Done when |
|---|---|---|---|
| **A1** | Lineage | Entra directory audits as a log format; React follows children (`follow_children`); race world and attackers emit the records | In the race, no AWS key and no Entra secret the attacker made survives `react-v2`. Every child action passes the guards and the containment allowlist. |
| **A2** | Leak watch | `RFX-S-007`; GitHub secret scanning alerts, AWS Health events, the quarantine policy in CloudTrail; per-rule `ratify_window` | Each of the three sources raises `RFX-S-007` on fixtures, no raw secret is kept, resolved or false-positive alerts are skipped, and the example policy contains on it. |
| **A3** | Slow burn | `RFX-S-008`; tuned on dev seeds | Human-paced `aws-smash` and `github-pat` alert in the race. On held-out seeds 111 to 120, false alerts are published and the example policy makes 0 wrong containments. |
| **A4** | Shrink | `reflex shrink`; the race's shrunk world | Policies are valid JSON with only documented keys; a credential's own baseline calls are all allowed by its shrunk policy; the race publishes objective calls denied. |
| **A5** | Interop | Sigma export; OCSF findings | Every exported rule parses with Sigma's required keys; OCSF output parses and carries every alert. |
| **A6** | Race v2 and gate | Leak routes; new contenders; `docs/results-v2.0.md`; write-up; release notes | The v2.0 gate passes in CI. |

### 22.7 v2.0 release gate

| Gate | Target |
|---|---|
| **Ahead of the leak** | Public route, agentic speed: the share of races where `react-v2` contains the leaked credential before the attacker's first call is published, at every swept delay. Reported as measured, not a target. |
| **Lineage** | No AWS key or Entra secret the attacker makes survives `react-v2`, at either speed. |
| **Slow burn** | Human-paced attacks: alerts are published per attacker. |
| **Benign cost** | Held-out seeds 111 to 120: the v2 example policy applies 0 actions to credentials that were never attacked; asks and false alerts are published beside v0.3's. The race over the v0.2 benign fixtures applies nothing. |
| **Read-only** | No new write operation: the allowlists are unchanged except for reads, each in `docs/permissions.md` with a test. Shrink never applies a policy. |
| **Deterministic, sealed, honest** | As v1.0 (21.7). Every race published, losses included. |
| **Secret hygiene** | A secret scanning alert's secret is hashed in memory and dropped; no file, log or output holds it (test). |
| **Live** | Not measured until a lab exists. The release notes say so. |

## 23. v3.0 Contested

**One line:** v2.0 assumed an attacker who doesn't know Reflex is there. v3.0 assumes one who
has read Reflex's source, which is public: it hides as Reflex, frames innocent credentials,
floods the caps, turns the logs off, plants persistence that outlives the key, and attacks
Reflex's own release. v3.0 closes each of those, and the race measures every one.

The research and a red team of v2.0.0's own code are in `docs/landscape-v3.md`. The red team
found:

| Weakness in v2.0.0 | v3.0 answer |
|---|---|
| An event whose user agent contains `reflex/` is never examined (tested: a burst goes silent) | **Self-defence:** Reflex's own calls are those from Reflex's own identities *and* user agent. The user agent from anyone else is an alert, `RFX-S-009` |
| A quarantine policy attached by anyone counts as AWS's report, and the example policy acts on it at once | **Self-defence:** only AWS's own attachment is a confirmed report; any other is a lower-severity alert that waits out the ratify window |
| Caps are first come, first served | **Self-defence:** pending actions go by severity, and part of each cap is kept for critical alerts |
| The ledger can be rewritten whole | **Self-defence:** `reflex ledger head` and `verify --expect` seal the head outside the folder |
| A sleeper's network becomes known | **Self-defence:** baseline maturity: a network or agent first seen in the last days of the baseline doesn't count as known |
| Attacker text reaches Markdown pages unescaped | **Self-defence:** one function renders all log-derived text; JSON marks it |
| No detector for turning logging off or down | **Blind spots:** `RFX-S-010`, defences impaired; a source that goes quiet is reported |
| Logs are trusted as given | **Blind spots:** `reflex logs verify` checks CloudTrail digest files |
| Persistence beyond keys, sessions and app secrets isn't seen | **Footholds:** `RFX-S-011` and a foothold sweep |
| Releases have no provenance | **Release hardening:** built and attested in CI |

v3.0 stays a simulation and fakes: there is still no lab account. The live rows say "not
measured".

### 23.1 What others do, and what v3.0 takes

See `docs/landscape-v3.md` for links. In short:
- Adversaries blind logging (Scattered Spider), look local (Volt Typhoon, Midnight Blizzard),
  persist through federation and app roles (Storm-0501, Midnight Blizzard, LUCR-3), burn and
  rotate short-lived identities, and use one key from many addresses (GTIG 2026).
- Security tools' own Actions were hijacked (tj-actions 2025, Trivy and KICS 2026).
- AI labs' threat teams report agentic intrusions reaching admin in minutes to hours, stolen AI
  API keys resold, and log fields used to steer AI summaries.
- Taken: CloudTrail digest checking, build attestations, a read-only MCP server with labelled
  attacker text, AI API keys as a credential kind, the persistence sweep.
- Left: deleting anything, calling GitHub's revocation API, putting an LLM in the decision,
  exposing containment to an agent, publishing to PyPI (the owner's call).

### 23.2 Goals

1. **Self-defence (Reflex can't be hidden behind, framed or quietly rewritten).**
   - Reflex's own calls: an event is Reflex's only if its user agent carries `reflex/` *and*
     its principal is one of Reflex's identities (the documented `ReflexReadOnly` and
     `ReflexContain` roles, plus any given with `--responder`). The user agent from any other
     principal raises `RFX-S-009`, "posing as Reflex" (critical), and the event is examined
     as usual.
   - Exposure provenance: a quarantine attachment counts as AWS's report only when AWS made it
     (`TODO(verify)`: the record's `userIdentity`). Any other actor raises `RFX-S-007` at
     high, not critical, with the actor named. The example policy acts at once only on
     critical.
   - Caps: pending actions are tried in order of severity, then age. `caps.reserve` (default
     a third) of each cap is kept for critical alerts. Hitting a cap is written to the ledger
     and shown in `reflex status`.
   - Ledger: `reflex verify` prints the head hash; `reflex verify --expect HASH` fails unless
     the chain still contains that line. Kept outside `.reflex/`, it catches a rewrite.
   - Baseline maturity: networks and agents first seen in the last `maturity` (default 3 days)
     of the baseline are learned but not trusted to make an event familiar. Moved to C5 when
     building C1: it changes every baseline, so it lands with the race that measures it.
   - Untrusted text: every Markdown page renders log-derived text through one function that
     strips control characters, neutralises Markdown and HTML, and caps the length.
2. **Blind spots (a gap is never silence).**
   - `RFX-S-010`, "defences impaired": a credential turns off or down CloudTrail, GuardDuty,
     AWS Config or Bedrock invocation logging, or changes the lifecycle or policy of a bucket
     a trail writes to. Critical when the credential never did it before.
   - Quiet sources: Sense reports a log source whose records stop while others go on.
   - `reflex logs verify`: reads CloudTrail digest files beside the logs; a log file whose
     SHA-256 doesn't match is an alert, a file the digest lists but the export lacks is a gap,
     and a broken digest chain is a gap. The signature itself is not checked (`TODO(verify)`).
3. **Footholds (what outlives a rotated key).**
   - `RFX-S-011`, "foothold": a credential creates a user, a console password, an identity
     provider, a Roles Anywhere trust anchor, a KMS grant or an Identity Center assignment;
     edits a role's trust policy; turns on termination protection; adds a federated
     credential, an app role grant, a consent or a federated domain in Entra; registers a
     self-hosted runner or changes repository visibility in GitHub.
   - Burn and rotate: a credential creates and deletes users or keys within 30 minutes.
   - Lineage lists every foothold as a Tier 2 ask; the debt page keeps it open until it's
     gone.
4. **AI-era credentials and agent-safe output.**
   - AI API keys (OpenAI, Anthropic, Google AI) as an intake kind: identified, fingerprinted,
     and given a rotation playbook. Reflex reads no usage logs for them, so use is Unknown.
   - `RFX-S-012`, "fan-out": one credential used from many networks with one agent within an
     hour (distributed abuse, GTIG 2026).
   - `reflex mcp`: a read-only MCP server over stdio for a case or Sense folder. It exposes
     reading tools only; every log-derived string is inside an `untrusted` field. No
     containment is reachable through it.
5. **The contested race.** Six adversaries who know Reflex, each against `react-v2` (v2.0.0's
   behaviour) and `react-v3`:
   - `camouflage`: aws-smash with Reflex's user agent;
   - `framer`: attaches the quarantine policy to production users it doesn't hold;
   - `flooder`: trips alerts on decoy credentials to burn the caps, then smashes;
   - `blinder`: stops the trail, then smashes;
   - `sleeper`: uses the key quietly from its own network for days first;
   - `persister`: adds an identity provider and edits a trust policy, then waits.
6. **Release hardening.** A release workflow builds the wheel and sdist on a tag, attests their
   provenance with GitHub artifact attestations, and attaches them to the release;
   `docs/verify-release.md` says how to check them.

### 23.3 Non-goals for v3.0

- **No new write operation.** Footholds are asks. Nothing is deleted.
- **No AI in the loop**, and no containment through MCP.
- **No live polling, no live race.** Still no lab.
- **No PyPI publishing.** The owner decides.

### 23.4 Scoring the contested race

As v2.0 (22.5), plus, per adversary:
- **hidden**: the race ended with no alert on the attacker's credential;
- **benign actions**: actions applied to credentials the attacker never held (framer);
- **delay**: time from the real alert to its containment (flooder);
- **foothold left**: a foothold still in place at the end (persister).

### 23.5 Milestones

| # | Milestone | Build | Done when |
|---|---|---|---|
| **C1** | Self-defence | Identity-bound own calls and `RFX-S-009`; exposure provenance; severity-ordered caps with a reserve; `ledger head` and `--expect`; baseline maturity; one untrusted-text renderer | The camouflaged burst fixture alerts; a quarantine attached by a user doesn't act at once; a critical action gets through a full cap; a rewritten ledger fails `--expect`; an injected user agent renders inert in every Markdown page |
| **C2** | Blind spots | `RFX-S-010`; quiet sources; `reflex logs verify` | Each impairment action alerts on fixtures; a removed and an edited log file are found from digests |
| **C3** | Footholds | `RFX-S-011`; burn and rotate; lineage asks and debt items | Each foothold action alerts; each is an ask and a debt item; benign corpora: false alerts published |
| **C4** | AI-era credentials | AI key intake and playbooks; `RFX-S-012`; `reflex mcp` | Keys are identified without keeping the secret; the MCP server answers only read tools and labels attacker text (test) |
| **C5** | Contested race | Six adversaries; `react-v2` and `react-v3`; `docs/results-v3.0.md` | Every race published; `react-v3` is not hidden by camouflage, applies nothing to framed credentials, and its critical containment isn't delayed by the flood |
| **C6** | Release hardening and gate | Release workflow with attestations; `docs/verify-release.md`; v3.0 gate; release notes | The v3.0 gate passes in CI |

### 23.6 v3.0 release gate

| Gate | Target |
|---|---|
| **Not hidden** | Camouflage and blinder: `react-v3` alerts in every race; published beside `react-v2` |
| **Not framed** | Framer: `react-v3` applies 0 actions to credentials the attacker never held |
| **Not starved** | Flooder: `react-v3`'s critical containment is not delayed by the caps |
| **Footholds seen** | Persister: every foothold alerts and is listed as an ask |
| **Benign cost** | Held-out seeds 111 to 120: 0 actions on credentials never attacked; false alerts and asks published beside v2.0's |
| **Read-only** | No new write operation; the allowlists are unchanged since v1.0.0 (pinned test); MCP exposes no containment |
| **Deterministic, sealed, honest** | As v2.0. v1.0's and v2.0's published results still reproduce |
| **Live** | Not measured. The release notes say so |

## 24. v4.0 The Arc

**One line:** Reflex has had a command line and Markdown pages. v4.0 gives it a face: **Arc**, a
console that shows one incident the way the reflex arc runs, from the leak to the hand off the
stove, and a public showroom that replays the published races in it. It reads Reflex's own
output, works offline, changes nothing, and treats every byte of log text as hostile.

The research is in `docs/landscape-v4.md`; the brand in `docs/brand.md`.

| What people do today | v4.0 answer |
|---|---|
| Read `alerts.md`, `actions.json`, `asks.json` and `debt.md` side by side in an editor | **Arc:** one screen. Where the attacker is, what Reflex did, what waits for a human |
| Work out the exposure window by hand from timestamps | **The arc:** leak, first use, alert, ratify window, containment, proof of death, each with its time |
| Miss that logs arrive minutes late | **Timeline:** every record drawn from when it happened to when Reflex could see it |
| Draw the blast radius on a whiteboard | **Blast:** the leaked credential and everything it made, coloured by state |
| Ask "did the caps hold anything back?" | **Queue:** due actions with their countdown, the cap meter and its reserve |
| Can't show the project without a cloud account | **Showroom:** a GitHub Pages site that runs Arc on the published, simulated races |

v4.0 stays a simulation and fakes: there is still no lab account.

### 24.1 What others do, and what v4.0 takes

See `docs/landscape-v4.md` for links. In short:
- Graph-first identity tools (BloodHound CE's attack paths, its OpenGraph) make blast radius
  a picture people act on. Taken: a lineage graph. Left: a graph database.
- Incident consoles (Grafana Incident, incident.io, ServiceNow) centre on one chronological
  timeline with typed entries. Taken: lanes for attacker, logs and Reflex.
- Local web UIs keep getting hit through DNS rebinding and cross-site requests (Glances
  CVE-2026-32632, Playwright MCP CVE-2025-9611, the MCP TypeScript SDK's rebinding advisory).
  Taken: a Host allowlist, a per-run token, GET only, a strict CSP, loopback only.
- Left: npm and a JavaScript build chain (v3.0 hardened the supply chain; a frontend must not
  undo it), web fonts and CDNs, telemetry, a hosted service, writes from the browser.

### 24.2 Goals

1. **Brand.** Reflex gets an identity of its own: a mark (one pulse, one spike), a wordmark, a
   palette where colour carries meaning (heat is the attacker, ice is Reflex, amber is what a
   human must look at), type from the system's own fonts, and a voice. `docs/brand.md` holds it;
   the README, the console, the showroom and the race replay use it.
2. **The bundle.** `console/bundle.py` reads one folder of Reflex output (Sense, Shadow, React
   state, cases, debt, a race) into one JSON document. Every field Reflex made is kept apart
   from text that came from logs, which is cleaned as MCP cleans it. What the folder lacked is
   listed as "not read", never as nothing found.
3. **Arc, the console.** `reflex console FOLDER` serves the bundle and one static page on
   `127.0.0.1` at a random port, with a random token in the URL. Views:
   - **Arc:** the incident's arc, each stage with its time and grade, and the exposure clock;
   - **Timeline:** attacker, logs and Reflex in lanes; each record drawn from event to delivery;
   - **Blast:** the lineage graph, coloured by state (live, contained, asked, unknown);
   - **Queue:** pending and applied actions, countdowns, the cap meter with its reserve;
   - **Gaps:** log sources and when each last spoke, impairments, sources not read;
   - **Asks:** what waits for a human, each with its `reflex done` command.

   A command palette (Ctrl-K) and keys for every view. Every action is a command to copy; the
   console changes nothing.
4. **Export.** `reflex console FOLDER --export incident.html` writes the same console as one
   self-contained file, bundle inside, for a ticket or a post-incident review.
5. **Showroom.** `scripts/build_site.py` builds `site/` from the published results: the brand,
   the adversary scoreboard, and Arc running on simulated races. A Pages workflow deploys it;
   the owner turns Pages on.

### 24.3 Non-goals for v4.0

- **No writes from the browser.** Veto, approve, undo and done stay on the command line; the
  console prints the command. A local page that can write is a target for every site the
  operator visits.
- **No npm, no build chain, no external requests.** Plain JavaScript, SVG and CSS, shipped in
  the wheel.
- **No new cloud operation.** The allowlists stay as v1.0.0 shipped them.
- **No live polling.** The console shows a folder; rerun Sense to refresh it.

### 24.4 Safety rules for the console

- Binds to `127.0.0.1` only; the port is random unless given.
- Every request needs the token from the URL the command prints; it lives in memory.
- The `Host` header must be `127.0.0.1:<port>` or `localhost:<port>`; anything else is refused
  (DNS rebinding).
- Only `GET` and `HEAD`. Anything else is 405.
- Headers on every response: a CSP that allows only the page's own script and style,
  `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store`. No CORS headers.
- The page sets text with `textContent` only: no `innerHTML`, no `eval`, no inline handlers.
  A test reads the script and fails on any of them.
- Paths never come from the request: the server serves the page, its assets and the bundle.

### 24.5 Milestones

| # | Milestone | Build | Done when |
|---|---|---|---|
| **D1** | Brand | `docs/brand.md`; mark and wordmark as SVG; colour and type tokens; README header; race replay restyled | The tokens pass contrast checks in a test; README shows the mark |
| **D2** | Bundle and server | `console/bundle.py`; `reflex console` with the 24.4 rules; `--export` | A race folder, a Sense folder and an empty folder bundle; hostile log text arrives cleaned; each 24.4 rule has a test |
| **D3** | Arc | The six views, palette and keys, in `console/static/` | Every view renders a race bundle (browser check in the PR); the static-safety test passes; page under 150 KB |
| **D4** | Showroom | `scripts/build_site.py` and `console/site.py`, built into `_site/`, not committed; Pages workflow pinned by commit | The site builds from published results only, says "Simulated" on every page, and links `verify-release.md` |
| **D5** | Gate and release | v4.0 gate; release notes; README "What v4.0 adds" | The v4.0 gate passes in CI |

### 24.6 v4.0 release gate

| Gate | Target |
|---|---|
| **Read-only** | Allowlists unchanged since v1.0.0 (pinned); the console answers only `GET` and `HEAD`; nothing under `console/` imports `react`, `providers` or `safety` |
| **Hostile text** | A bundle built from logs with script tags, bidi characters, `javascript:` links and fake commands renders them inert (test over the bundle and the static script) |
| **Local only** | Wrong Host, missing token and a cross-site request are refused (tests) |
| **Small and self-contained** | No external URL in the page; page and assets under 150 KB; no new runtime dependency |
| **Honest** | "Not read" for missing sources; "Simulated" on every showroom page and every race bundle |
| **Deterministic** | v1.0, v2.0 and v3.0 published results still reproduce (pinned) |
| **Live** | Not measured. The release notes say so |

## 25. v5.0 Outbreak

**One line:** Reflex has answered "one key leaked". The attacks of 2025 and 2026 steal keys by
the thousand: a poisoned GitHub Action or npm package reads every secret its runners can see,
spreads with the tokens it took, and comes back through whatever the rotation missed. v5.0
answers an outbreak: it works out from the IOC which credentials were exposed, contains what it
can at outbreak scale, rotates the rest in an order that stops the attacker re-stealing the new
values, and proves the outbreak is over.

The research is in `docs/landscape-v5.md`.

| What responders do today | v5.0 answer |
|---|---|
| Read every workflow by hand to find which ran the bad action, with which secrets | **Scope:** `reflex outbreak scope` turns an IOC and the operator's exports into a graded list of exposed credentials |
| Rotate from a spreadsheet, in whatever order | **Waves:** a "who can read whom" graph; readers first, cycles together, so new values aren't re-stolen (Trivy's second wave) |
| Call it done when the list is ticked | **Proof:** `reflex outbreak status` passes only when every exposed credential is proven dead and every foothold is closed |
| Wait for caps meant for one incident | **Outbreak mode:** a human declares it, it expires, and it gets its own budget for the credentials on the list |
| Miss a worm spreading with a stolen token | **Spread:** `RFX-S-013`, one GitHub credential changing many repositories; `RFX-S-014`, many credentials reported exposed from one place |

v5.0 stays a simulation and fakes: there is still no lab account.

### 25.1 What others do, and what v5.0 takes

See `docs/landscape-v5.md` for links. In short:
- Worms (Shai-Hulud, Mini Shai-Hulud) and CI campaigns (TeamPCP, tj-actions, Trivy) steal every
  secret a runner can reach and spread with stolen GitHub and registry tokens.
- GitHub's guidance: referenced secrets and the `GITHUB_TOKEN` can be harvested from a
  compromised runner; unreferenced secrets are scrubbed.
- Trivy was hit twice because the first rotation missed a credential that could read the rest.
- Detection tools exist; turning an IOC into a rotation list, an order and a proof is by hand.
- Taken: scoping from exports, rotation waves, a completeness proof, a declared outbreak mode,
  npm and PyPI token kinds, spread detection. Left: network fetches, runner memory, token
  revocation APIs, package scanning, SaaS OAuth grants, any new cloud operation.

### 25.2 Goals

1. **Scope.** `reflex outbreak scope --ioc ioc.yaml --workflows DIR --runs runs.json
   [--inventory inventory.yaml] [--trusts trusts.json] [--lockfiles DIR] --out outbreak/`.
   - The IOC names what was compromised (an action and its bad commits, whether its tags were
     moved; or a package and its bad versions) and a window.
   - A job is **affected** when a run of it started in the window and it uses the action at a
     bad commit (Confirmed), at a tag or branch while tags were moved (Possible), or runs an
     install that resolves a bad version (Confirmed with a lockfile showing it, Possible
     without). A job pinned to a commit not on the list is not affected.
   - An affected job exposes the secrets it references (Confirmed), every secret available to
     it when it passes `secrets: inherit` (Possible), its `GITHUB_TOKEN` (Confirmed; it expires
     when the job ends, which the row says), and with `id-token: write` every AWS role whose
     trust policy accepts the repository's OIDC subject (Possible).
   - The inventory says what each secret holds (kind, credential ID or fingerprint, where else
     it is stored); a secret it doesn't list is an "unknown credential", never dropped.
   - Writes `exposure.json` and `exposure.md`. An input not given is a gap, named.
   - Files only: no network call. The docs give the `gh` and `git` commands that export them.
2. **Spread.**
   - npm (`npm_`) and PyPI (`pypi-`) tokens at intake, with a playbook as for AI keys.
   - `RFX-S-013`, spreading: one GitHub credential that, within an hour, creates repositories,
     changes their visibility, changes Actions secrets or branch protection, or pushes, in three
     or more repositories. A repository it creates and then changes the visibility of is enough
     on its own. Critical for that, or for ten repositories.
   - `RFX-S-014`, mass exposure: five or more credentials reported exposed from one place (a
     repository or a commit) within an hour. Each one's alert says how many came with it and
     points to `reflex outbreak scope`.
3. **Waves and proof.**
   - `reflex outbreak plan outbreak/ [--reach DIR]` builds the reader graph: A reads B when B
     is stored where A can read it. A GitHub token that can write to a repository reads that
     repository's Actions secrets (it can push a workflow that prints them); an AWS key whose
     reach includes reading the store (Secrets Manager, SSM parameters) reads what is stored
     there. Edges from reach are Confirmed or Possible as reach graded them.
   - Waves: strongly connected parts in reader order. A cycle is one wave, rotated together.
     Within a wave, credentials used after exposure come first, then reach.
   - Each credential's steps: contain (Tier 1, where Reflex can), rotate (the Heal playbook
     command), prove dead (`reflex heal verify`).
   - `reflex outbreak status outbreak/ [--state DIR] [--heal DIR]` reads React state and Heal
     proofs and marks from `reflex outbreak mark`. It exits 0 only when every exposed
     credential is proven dead or marked rotated with a reason, and every foothold ask is done;
     otherwise exit 9, with what remains, first wave first.
4. **Outbreak mode.**
   - `reflex outbreak declare outbreak/ --state DIR --expires 12h --reason "..."`, and
     `reflex outbreak end`. Only from the command line; it expires within 48 hours; both are
     written to the ledger.
   - While it is declared, React queues containment for every Confirmed exposed credential it
     can contain, wave by wave, before any alert. Those actions draw on `caps.outbreak` (per
     hour; 0, the default, is off), not on the normal caps. Nothing off the exposure list may
     use it.
   - Same Tier 1 actions, scope, never-list and ratify window. No new operation.
5. **The outbreak race.** `race/outbreak.py`, a simulated org of repositories, workflows,
   runners, secrets and stores. A compromised action version runs in the window; the worm takes
   what each run exposes, uses stolen GitHub tokens with write access to spread to more
   repositories, and re-reads rotated values through any reader still live. Contenders:
   - `manual`: rotation from a list in name order after the IOC is public;
   - `react-v3`: v3.0, one alert at a time under its caps;
   - `react-v5`: scope, outbreak mode and waves.

   Measures: credentials stolen, re-stolen after rotation, repositories infected, time until
   every exposed credential is dead, and credentials still working at the end. Held-out seeds
   111 to 120; `reflex race bench --release 5.0`; every race published.
6. **Arc and the showroom.** The bundle reads `outbreak/`. A seventh view, **Outbreak**: a tile
   per credential coloured by state, the waves with their commands, the completeness meter, and
   spread over time. The showroom adds the outbreak scoreboard and Arc on an outbreak race.

### 25.3 Non-goals for v5.0

- **No new cloud operation.** The allowlists stay as v1.0.0 shipped them.
- **No network in scoping.** The operator exports workflows, runs and inventories; Reflex reads
  files.
- **No token revocation API.** GitHub, npm and PyPI tokens stay asks.
- **No runner memory, no Actions log content, no package scanning.**
- **No SaaS OAuth grants.** Reflex reads no SaaS logs yet; the landscape says so.

### 25.4 Safety rules for outbreak mode

- Declared by a human on the command line, with a reason; never from a log, an alert or the
  console. Expires within 48 hours; `end` stops it at once.
- Its budget is used only by actions on credentials in the declared exposure list, fingerprint
  for fingerprint. A decoy alert can't spend it.
- Every other guard is unchanged: kill switch, `--execute`, `mode: react`, scope, never-list,
  ratify window, Tier 1 only.
- The declaration, its exposure list's hash and its end are in the ledger.

### 25.5 Milestones

| # | Milestone | Build | Done when |
|---|---|---|---|
| **E1** | Scope | `outbreak/scope.py`, `reflex outbreak scope`, fixtures with ground truth | Every labelled exposure in the fixtures is found at its grade; no job pinned to a good commit is affected; missing inputs are gaps |
| **E2** | Spread | npm and PyPI kinds and playbooks; `RFX-S-013`, `RFX-S-014` | Fixtures raise each; benign corpora raise none |
| **E3** | Waves and proof | `outbreak/plan.py`, `plan`, `status`, `mark` | A reader is always in an earlier wave than what it reads, or the same one; status fails until the last credential is proven dead |
| **E4** | Outbreak mode | `declare`, `end`; React queues and budgets | Each 25.4 rule has a test; v3.0's races still reproduce byte for byte |
| **E5** | The outbreak race | `race/outbreak.py`, bench `--release 5.0`, `docs/results-v5.0.md` | Published and pinned; every race reproduces |
| **E6** | Arc and showroom | Outbreak view, bundle, showroom section | The view renders an outbreak race (browser check in the PR); page under 150 KB |
| **E7** | Gate and release | v5.0 gate; release notes; README | The v5.0 gate passes in CI |

### 25.6 v5.0 release gate

| Gate | Target |
|---|---|
| **Read-only** | Allowlists unchanged since v1.0.0 (pinned); nothing under `outbreak/` makes a network call or imports a provider |
| **Scope** | 100% of labelled Confirmed exposures found in the fixtures; none from a job pinned to a good commit |
| **Order** | `react-v5` re-stolen credentials: 0 in every published race |
| **Proof** | `status` exits 9 while any exposed credential lacks a proof or a mark |
| **Bounded** | Outbreak mode: CLI only, expires within 48 h, ledgered, unusable off the list (tests) |
| **Honest** | Missing inputs are gaps; Possible is never shown as Confirmed; "Simulated" everywhere it applies |
| **Deterministic** | v1.0 to v4.0 results reproduce; v5.0 bench pinned |
| **Live** | Not measured. The release notes say so |

## 26. v6.0 Third Party

**One line:** Your vendor was breached, and its keys to your systems went with it. In 2025 and
2026 the largest data thefts didn't need a leaked key of yours: an attacker took one vendor's
OAuth tokens (Salesloft Drift, Gainsight, Klue) and used them to pull data from hundreds of
companies' Salesforce, then searched what it took for AWS keys, passwords and Snowflake tokens.
v6.0 answers a vendor breach: it lists every grant that vendor holds in your estate and what
each can reach, reads the logs for bulk pulls and token sweeps, finds the secrets in what was
taken, and hands all of it to v5.0's outbreak machinery to contain, rotate in waves and prove
over.

The research is in `docs/landscape-v6.md`.

| What responders do today | v6.0 answer |
|---|---|
| Wait for the vendor's email, then search each admin console for its apps | **Grants:** `reflex vendor grants` turns exports from Entra, GitHub and Salesforce into one inventory: every integration, its publisher, what it can reach, when it was last used |
| Revoke in the vendor's dashboard and assume that's the end | **Scope:** `reflex vendor scope` matches an advisory to the grants and the secrets you gave the vendor, and writes an outbreak list, so `outbreak plan`, `declare` and `status` work unchanged |
| Ask the SaaS vendor's support for the attacker's queries | **Pulls:** Salesforce event logs are read; `RFX-S-015` flags an integration pulling far more than it ever has, `RFX-S-016` many grants first used from one new network |
| Hope nothing sensitive was in the support cases | **Loot:** `reflex vendor loot` scans the exported records the grant could read for credentials, in memory, and writes derived values that Sense, React and the outbreak plan read |

v6.0 stays a simulation and fakes: there is still no lab account and no Salesforce org.

### 26.1 What others do, and what v6.0 takes

See `docs/landscape-v6.md` for links. In short:
- A vendor breach steals OAuth tokens into many customers at once. Salesforce revoked Drift's
  and Gainsight's tokens platform-wide, but each customer still had to find what was taken,
  what else the vendor held, and what was in the data.
- The attacker bulk-tested tokens, exported whole objects (Account, Case, User, Opportunity),
  deleted its query jobs, and searched the data for `AKIA`, passwords and Snowflake tokens.
  Google's advice: review integrations, search for the IOCs, search the data for secrets, revoke
  and rotate.
- SaaS security posture tools inventory OAuth grants; secret scanners scan repositories. Few
  connect a vendor advisory to "which of my grants, what they reached, what keys were inside,
  and is it over".
- Attackers increasingly work at machine speed: a key found in loot may be used in minutes.
- Taken: grant inventory from exports, advisory matching, Salesforce bulk-pull detection,
  scanning loot for credentials, reuse of v5.0's outbreak list, waves and proof. Left: any SaaS
  API call, any revocation by Reflex outside v0.4's Tier 1 actions, Salesforce real-time event
  streaming, data loss prevention, and reading the content of mail or files.

### 26.2 Goals

1. **Grants.** `reflex vendor grants [--entra FILE] [--github FILE] [--salesforce FILE] --out
   vendor/` reads exports the operator makes with documented commands (`az rest` for service
   principals, delegated permission grants and app role assignments; `gh api` for an org's app
   installations; `sf data query` for connected app OAuth usage). Writes `grants.json` and
   `grants.md`: per grant, its platform, app ID, name, publisher, permissions, a reach class
   (`admin` when it can make credentials or change who can do what; `write`; `read-all` when
   it reads whole data sets such as all mail, all files or all records; `read`), who consented,
   and last use when the export has it. Standing risks are listed: an `admin` grant to a third
   party, and a grant unused for 90 days. A platform not given is a gap. Files only.
2. **Scope.** `reflex vendor scope --advisory advisory.yaml --grants vendor/ [--shared
   shared.yaml] [--loot vendor/] --out outbreak/`.
   - The advisory names a vendor, its app IDs per platform, its publisher (verified publisher ID
     or domain), a window, and optional IOCs (networks, user agents), and says whether the
     vendor's store of customer secrets was taken.
   - A grant whose app ID the advisory names is exposed, Confirmed. A grant matched only by
     publisher or domain is Possible: vendors publish several apps.
   - `shared.yaml` lists credentials the operator gave the vendor (IDs or fingerprints only):
     Confirmed when the advisory says the vendor's secret store was taken, Possible otherwise.
   - Loot findings (goal 4) are Confirmed: they were in data an exposed grant could read.
   - Writes `exposure.json` and `exposure.md` in v5.0's format, so `reflex outbreak plan`,
     `declare`, `mark` and `status` work unchanged. An exposed grant reads what its reach
     covers: a Salesforce grant reads the records loot came from, so the plan blocks the grant
     before the keys inside are rotated.
   - Outbreak mode contains an exposed Entra grant with `entra.disable_service_principal` (v0.4,
     reversible). GitHub and Salesforce grants stay asks with exact steps. No new operation.
3. **Pulls.** A Salesforce event log reader for exported EventLogFile CSVs (API Total Usage and
   Bulk API), each row an event of the connected app, with the object and rows processed kept
   as a pull. Two detectors:
   - `RFX-S-015`, bulk pull: one integration, within an hour, processes at least ten times the
     rows it ever processed in an hour before and at least 10,000 rows, or reads an object it
     never read before in bulk. Critical for User or Case, or 100,000 rows.
   - `RFX-S-016`, integration sweep: five or more integration tokens (a connected app and the
     user it acts as, or a service principal) first used from the same network within an hour.
     Logs don't name publishers, so tokens are counted, not vendors.
   - `reflex vendor hunt --advisory ... LOGS` lists every log event matching the advisory's
     networks, user agents or app IDs, as Confirmed use per grant.
   - Salesforce field names carry `TODO(verify)` until checked against an export.
4. **Loot.** `reflex vendor loot --export DIR --grants vendor/ --out vendor/` scans exported
   records (CSV, JSON, JSONL) for credentials with intake's identifiers. A match becomes derived
   values only: kind, fingerprint (or AWS key ID or GitHub hashed token), first and last four
   characters where allowed, record, field. Writes `loot.jsonl` in a form `--leaks` accepts, so
   React can contain an AWS key found in a support case before an alert, and `loot.md`. A
   generic `password=` or `secret:` hit is a Possible finding with a fingerprint only. The
   values never reach a file, a log line or an error.
5. **The vendor race.** `race/vendor.py`: a simulated company with one vendor's grants into
   Salesforce, Entra and GitHub, and secrets pasted into support cases. The attacker holds the
   vendor's tokens, sweeps them, bulk-exports, searches the loot, and uses what it finds within
   minutes. Contenders:
   - `manual`: waits for the vendor's notice, revokes in the vendor's dashboard, rotates the
     secrets it shared;
   - `react-v5`: v5.0, alerts on the cloud keys only once they are used;
   - `react-v6`: grants, pulls, loot and outbreak mode.

   Measures: records taken, loot credentials used before they were contained, minutes until
   every exposed grant and credential is dead, and what still works at the end. Held-out seeds
   111 to 120; `reflex race bench --release 6.0`; every race published, losses included.
6. **Arc and the showroom.** The bundle reads `vendor/`. An eighth view, **Vendor**: the
   grants by platform with reach and state, the pulls over time against each grant's normal,
   and the loot by kind. The showroom adds the vendor scoreboard and Arc on a vendor race.

### 26.3 Non-goals for v6.0

- **No SaaS API call and no new cloud operation.** The operator exports; Reflex reads files. The
  allowlists stay as v1.0.0 shipped them.
- **No revocation by Reflex** of a GitHub app, a Salesforce connected app or a token: those are
  asks with exact steps.
- **No content kept.** Loot scanning holds a record in memory only; no record text is written.
- **No reading of mail or file contents**, no data loss prevention, no SaaS posture scoring
  beyond the two standing risks.

### 26.4 Safety rules for loot

- Exported records are hostile: every field is treated as attacker text. Record IDs and field
  names are defanged before they are written.
- A matched value lives only in memory; outputs are scanned in tests for every fake value.
- A loot file must hold no secret: `check_no_secrets` runs on it before it is written.
- First and last four characters are kept for kinds where intake keeps them, never for a
  generic password hit.

### 26.5 Milestones

| # | Milestone | Build | Done when |
|---|---|---|---|
| **F1** | Grants | `vendor/grants.py`, `reflex vendor grants`, fake exports with ground truth | Every labelled grant is found with its reach class; missing platforms are gaps |
| **F2** | Scope | `vendor/scope.py`, `reflex vendor scope`; outbreak contains an Entra grant | Every labelled exposure is found at its grade; `outbreak plan` and `status` run on the output |
| **F3** | Pulls | Salesforce event log reader; `RFX-S-015`, `RFX-S-016`; `reflex vendor hunt` | Fixtures raise each; benign corpora raise none |
| **F4** | Loot | `vendor/loot.py`, `reflex vendor loot` | Every labelled credential in the fixture export is found; no output holds a value; React reads `loot.jsonl` |
| **F5** | The vendor race | `race/vendor.py`, bench `--release 6.0`, `docs/results-v6.0.md` | Published and pinned; every race reproduces |
| **F6** | Arc and showroom | Vendor view, bundle, showroom section | The view renders a vendor race (browser check in the PR); page under 150 KB |
| **F7** | Gate and release | v6.0 gate; release notes; README | The v6.0 gate passes in CI |

### 26.6 v6.0 release gate

| Gate | Target |
|---|---|
| **Read-only** | Allowlists unchanged since v1.0.0 (pinned); nothing under `vendor/` makes a network call or imports a provider |
| **Grants** | 100% of labelled grants found with their reach class |
| **Scope** | 100% of labelled Confirmed exposures found; a publisher-only match is never Confirmed |
| **Loot** | 100% of labelled fake credentials found; no output file holds any of their values |
| **Order** | In every published race, `react-v6` blocks each exposed grant before rotating what it read |
| **Honest** | Missing exports are gaps; loot used before Reflex could act is published as a loss; "Simulated" everywhere it applies |
| **Deterministic** | v1.0 to v5.0 results reproduce; v6.0 bench pinned |
| **Live** | Not measured. The release notes say so |

## 27. v7.0 Agents

**One line:** The keys your AI agents hold, and the text that can make them hand those keys over.
In 2026 the credentials that leaked fastest were the ones given to agents: a review bot in
GitHub Actions read a stranger's comment and posted its own secrets back; an infostealer took a
laptop's MCP configs with cloud keys in plain text; an attacker's agent took decoy credentials
from a tool list in 348 milliseconds and ran a 94-step intrusion in under 13 minutes. v7.0 lists
what every agent holds and who can steer it, scopes an injection or an infected host into
v5.0's outbreak list, raises the signals that come before and after the theft, and tells you how
to make each agent safe, because at machine speed prevention beats response.

The research is in `docs/landscape-v7.md`.

| What responders do today | v7.0 answer |
|---|---|
| Don't know which workflows run an agent, or what it can read | **Inventory:** `reflex agents inventory` lists every agent (MCP configs, agent `.env` files, agent steps in workflows), the credentials each holds, and who can steer it |
| Rotate "everything" after an injection or an infected laptop, by hand | **Scope:** `reflex agents scope` turns the runs an outsider started, or a host's config folder, into an outbreak list, so `outbreak plan`, `declare` and `status` work unchanged |
| Wait for the stolen key's first use | **Signals:** `RFX-S-017` an agent with secrets started by an outsider's text; `RFX-S-018` a credential harvesting secret values from a store |
| Read hardening blog posts | **Harden:** `reflex agents harden` writes the exact change per agent; `reflex agents check` fails a pipeline while an injectable agent holds a secret |

v7.0 stays a simulation and fakes: there is still no lab account, and Reflex never runs an agent.

### 27.1 What others do, and what v7.0 takes

See `docs/landscape-v7.md` for links. In short:
- Prompt injection through issues, comments and PR titles made agents in CI leak their own
  secrets (2026, three vendors' agents; one exploited in the wild). Vendor fixes didn't close
  the class. Guidance: assume injection succeeds when outsiders control the input; keep secrets
  and write tokens out of those workflows.
- Infostealers now look for agent config files; MCP configs often hold keys in plain text.
- Attacking agents use a stolen key within seconds and read every secret it can reach next.
- Taken: an agent inventory from files, injection and host scoping in v5.0's format, two
  signals, hardening steps and a pipeline check. Left: running, sandboxing or prompting any
  agent, reading prompts or model output, any agent vendor's API, and any new cloud operation.

### 27.2 Goals

1. **Inventory.** `reflex agents inventory [--configs DIR] [--workflows DIR --agents agents.yaml
   --inventory inventory.yaml] [--reach reach.yaml] --out agents/` writes `agents.json` and
   `agents.md`.
   - Configs: every MCP client config under DIR (a top-level `mcpServers` or `servers` object;
     each server's `command`, `args`, `env`, `url`, `headers`) and every `.env` file. A value
     that intake recognises is a held credential, kept as derived values only. A literal value
     in a secret-named variable (`*_TOKEN`, `*_KEY`, `*_SECRET`, `*PASSWORD*`) is a Possible
     credential, fingerprint only. `${...}` is a reference, named, never a value.
   - Workflows: today's workflow files (v5.0's layout). A job is an agent when one of its steps
     `uses:` an action `agents.yaml` lists or is given a secret it lists as a model key. Reflex
     never guesses an agent from a name. The secrets it holds come from v5.0's inventory
     (`secrets.NAME` resolved with GitHub's precedence, `toJSON(secrets)` and `inherit` mean
     all), plus `GITHUB_TOKEN` with its permissions.
   - Steered by: the workflow's triggers. `issue_comment`, `issues`, `discussion`,
     `discussion_comment`, `pull_request_review`, `pull_request_review_comment` and
     `pull_request_target` run on text anyone can write; a job condition on the commenter's
     `author_association` gates it.
   - Standing risks: `injectable` (outsiders' text in, a secret or write token in reach);
     `plaintext` (a secret written into a config file, which infostealers take); `long-lived`
     (an AWS access key where OIDC would give a one-hour role); `reader` (holds a credential
     that `reach.yaml` says reads other secrets); `shared` (one credential held by several
     agents). A source not given is a gap.
2. **Scope.** `reflex agents scope --agents agents/ [--runs FILE...] [--members FILE]
   [--incident incident.yaml] [--host DIR] --out outbreak/`.
   - A run of an agent's workflow in the incident window started by someone who isn't an org
     member (`triggering_actor`, checked against an exported member list) exposes everything
     that agent held: Confirmed when the incident names the run or the actor, Possible
     otherwise. Injection doesn't always work; a run is not proof.
   - `--host DIR`: a folder copied from an infected machine. Every credential in its agent
     configs is Confirmed exposed.
   - No member list is a gap, and every run is Possible.
   - Writes `exposure.json` and `exposure.md` in v5.0's format; `reflex outbreak plan --reach
     reach.yaml` orders the waves, so a credential that reads others goes first.
3. **Signals.** Sense reads the workflow-runs export as a log. Two detectors:
   - `RFX-S-017`, agent started by an outsider: a run of an injectable agent (`--agents`)
     started by a non-member (`--members`). One alert per credential the agent held that React
     can contain (an AWS key, an Entra app), so the existing policy rules contain it; one alert
     for the rest. High for `pull_request_target` or a write token, medium otherwise. A
     member's run raises nothing.
   - `RFX-S-018`, secret harvest: one credential reads the values of at least 5 secrets
     (Secrets Manager `GetSecretValue`, `BatchGetSecretValue`; SSM `GetParameter`,
     `GetParameters`, `GetParametersByPath` with decryption) within an hour, at least 3 it never
     read before. Critical at 10. An app reading its own secrets again raises nothing.
   - The example policy contains an AWS key on `RFX-S-017` (high) and `RFX-S-018`, after the
     usual ratify window. CloudTrail field names carry `TODO(verify)`.
4. **Harden.** `reflex agents harden --agents agents/ --out agents/` writes `harden.md`: per
   risk, the change as a YAML or JSON snippet (a member gate on `author_association`,
   `permissions: read-all`, the secret moved to an environment with required reviewers, OIDC
   instead of a key, a reference instead of a literal). It never edits a file. `reflex agents
   check --agents agents/` exits 5 while any agent is `injectable` or `plaintext`, for CI.
5. **The agent race.** `race/agents.py`, in seconds: a simulated org with agent workflows, some
   injectable, holding cloud keys, model keys and tokens. Strangers comment all day; an attacker
   injects, and when it works, its agent uses each AWS key within seconds, harvests the secrets
   that key reads, and leaves a foothold. Contenders:
   - `manual`: rotates when the theft is reported;
   - `react-v6`: contains a key once its use is alerted;
   - `react-v7`: also contains on `RFX-S-017` and `RFX-S-018`, so also after harmless
     outsiders' comments (counted as false containments);
   - `hardened`: `react-v7` after `reflex agents harden`'s changes to every injectable agent.

   Measures: keys stolen, keys used before containment, minutes the attacker held a working
   key, footholds left, false containments, and minutes until everything stolen is dead.
   Held-out seeds 111 to 120; `reflex race bench --release 7.0`; every race published.
6. **Arc and the showroom.** The bundle reads `agents/`. A ninth view, **Agents**: each agent,
   what it holds, who can steer it and its risks; on a race, how long each stolen key worked.
   The showroom adds the agent scoreboard and Arc on an agent race.

### 27.3 Non-goals for v7.0

- **No new cloud operation, no agent vendor API, no running an agent.** Files only.
- **No prompt or output scanning.** Reflex doesn't judge whether text is an injection.
- **No editing a workflow or config.** Hardening is printed for a person to apply.

### 27.4 Safety rules for agent configs

- Config and `.env` files hold real secrets in plain text. A value lives only in memory, long
  enough to derive its identity; outputs are checked with `check_no_secrets` before they are
  written, and tests plant fakes and look for them in every output.
- Config text is hostile: server names, commands and URLs are defanged; a command is never run.

### 27.5 Milestones

| # | Milestone | Build | Done when |
|---|---|---|---|
| **G1** | Inventory | `agents/inventory.py`, `reflex agents inventory`, fake configs and workflows with ground truth | Every labelled agent, credential and risk is found; no output holds a planted value |
| **G2** | Scope | `agents/scope.py`, `reflex agents scope` | Every labelled exposure at its grade; `outbreak plan` and `status` run on the output |
| **G3** | Signals | runs reader; `RFX-S-017`, `RFX-S-018`; policy rules | Fixtures raise each; benign corpora raise none |
| **G4** | Harden | `reflex agents harden`, `reflex agents check` | Every risk has a change; check exits 5 on the fixtures and 0 once fixed |
| **G5** | The agent race | `race/agents.py`, bench `--release 7.0`, `docs/results-v7.0.md` | Published and pinned; every race reproduces |
| **G6** | Arc and showroom | Agents view, bundle, showroom section | The view renders an agent race (browser check in the PR); page under 150 KB |
| **G7** | Gate and release | v7.0 gate; release notes; README | The v7.0 gate passes in CI |

### 27.6 v7.0 release gate

| Gate | Target |
|---|---|
| **Read-only** | Allowlists unchanged since v1.0.0 (pinned); nothing under `agents/` makes a network call, imports a provider or runs a process |
| **Inventory** | 100% of labelled agents, held credentials and risks found; no output file holds a planted value |
| **Scope** | 100% of labelled Confirmed exposures found; a run the incident doesn't name is never Confirmed |
| **Signals** | Fixtures raise `RFX-S-017` and `RFX-S-018`; benign corpora raise neither |
| **Harden** | Every risk in the fixtures has a change; `check` exits 5 before and 0 after |
| **Honest** | Keys used before anything could act and false containments are published; missing inputs are gaps; "Simulated" everywhere it applies |
| **Deterministic** | v1.0 to v6.0 results reproduce; v7.0 bench pinned |
| **Live** | Not measured. The release notes say so |

## 28. v8.0 Sessions

**One line:** When a person is phished, not a key leaked: find what the sign-in left behind, and
switch it off in an order that holds. In late 2026 the fastest way into a cloud was to have its
own people approve the attacker's sign-in. Device code phishing gave attackers Entra refresh
tokens and a registered device whose Primary Refresh Token survives the password reset (305
organisations in one campaign), GitHub OAuth tokens with `workflow` scope (GhostAction), and IAM
Identity Center portal sessions. The textbook response, reset the password, ends none of them.
v8.0 reads people's sign-ins, scopes what each phished person's attacker holds across all three
providers, raises the signals that come before and after, plans the eviction device first, and
proves each piece is no longer used.

The research is in `docs/landscape-v8.md`.

| What responders do today | v8.0 answer |
|---|---|
| Reset the password and hope | **Scope:** `reflex sessions scope` lists, per person, every device, method, session, OAuth token and portal session the attacker holds, graded |
| Revoke sessions first, so a rogue device gets back in | **Evict:** `reflex sessions plan` orders the steps device, method, sessions, password per provider; `mark` refuses a step while an earlier one is open |
| Call it over when the helpdesk ticket closes | **Status:** `reflex sessions status` exits 9 until nothing evicted is used again in the logs read after it |
| Miss device code sign-ins among a million sign-ins | **Signals:** `RFX-S-019` phished sign-in; `RFX-S-020` a foothold made right after a risky sign-in |
| Read the advice | **Check:** `reflex sessions check` fails while device code sign-in isn't blocked by Conditional Access |

v8.0 stays a simulation and fakes, and adds no operation: Reflex never revokes, deletes or resets
anything for a person. Every step is printed for a person to take.

### 28.1 What others do, and what v8.0 takes

See `docs/landscape-v8.md` for links. In short:
- Device code phishing hit Entra, GitHub and IAM Identity Center in 2026. In Entra a script
  registers a device for a PRT that survives the password reset; the vendors' advice is to
  delete the device first, then revoke sessions, then reset.
- Detection advice centres on device code sign-ins by people who never use them, a token used
  from a second network, and a device or MFA method registered right after.
- Taken: people's sign-ins and audit records as logs; scope across the three providers; two
  signals; an ordered eviction plan with proof; a Conditional Access check; the session race.
- Left: any new cloud operation; reading mail, files or chats; judging a page as phishing; Okta
  and Google.

### 28.2 Goals

1. **Scope.** `reflex sessions scope LOGS... --users users.json [--incident incident.yaml]
   --out sessions/` writes `sessions.json` and `sessions.md`.
   - Logs: Entra sign-ins (people's interactive and non-interactive sign-ins, which Sense has
     skipped since v0.2), Entra audit records (devices registered, owners added, security info
     registered), the GitHub audit log (OAuth token use: `hashed_token`, `oauth_application_id`,
     `token_scopes`), and CloudTrail from IAM Identity Center (`CreateToken`,
     `GetRoleCredentials`, by `onBehalfOf.userId`).
   - `users.json` links each person's Entra user ID, GitHub login and Identity Center user ID.
     A person not in it is named by what the log gives, and that's a gap.
   - A phished sign-in: a person's device code sign-in, or a sign-in from a network the
     incident names. What the attacker then holds, per person: `device` (registered in the
     window, or named by the incident's device pattern), `method` (security info registered in
     the window), `session` (Entra sessions used from an attacker network), `oauth-token` (a
     GitHub token first used in the window), `portal-session` and `role-session` (Identity
     Center tokens and role credentials obtained from an attacker network). Confirmed when the
     record comes from a network the incident names or matches its device pattern; Possible when
     it only falls in the window after a phished sign-in. No incident: nothing is Confirmed.
   - A source not given is a gap; a person with a gap is never called clean.
2. **Signals.** Sense keeps people's sign-ins apart from credential events, so no earlier
   detector changes. Two detectors:
   - `RFX-S-019`, phished sign-in: a person's successful interactive device code sign-in
     (`authenticationProtocol` `deviceCode` or `originalTransferMethod` `deviceCodeFlow`) when
     that person has no device code sign-in before the window. High when the app is the
     Microsoft Authentication Broker or the session is used from another network within an hour;
     medium otherwise.
   - `RFX-S-020`, foothold after a risky sign-in: within 24 hours of a person's risky sign-in
     (one `RFX-S-019` would raise, or an interactive sign-in from a network they never used),
     the same person registers a device or security info (high), or a new GitHub OAuth token of
     theirs with `workflow` scope is used (medium). Without a risky sign-in, nothing: people
     get new phones.
   - The example policy asks a person on both: there is no reversible action for a person's
     sign-in, and v8.0 adds none.
3. **Evict.** `reflex sessions plan --dir sessions/` writes `evict.md` and `evict.json`: per
   person, per provider, the steps in the order that holds. Entra: delete each device, remove
   each method, revoke sign-in sessions, reset the password. GitHub: revoke the OAuth
   authorisation, then review the pushes and workflow changes it made. AWS: delete the
   person's Identity Center sessions, then let or force each role session to expire.
   `reflex sessions mark --dir sessions/ STEP [--reason]` records a step done; it refuses a step
   while an earlier step of the same person and provider is open. `reflex sessions status --dir
   sessions/ LOGS...` reads logs from after the marks: anything evicted that is used again
   reopens its step. Exits 9 until every step is marked and nothing evicted is seen again, and
   while a provider has no logs after its last mark (a gap, never "quiet").
4. **Check.** `reflex sessions check --ca policies.json` reads exported Conditional Access
   policies. Fails (exit 5) unless an enabled policy blocks the device code flow for all users;
   lists the excluded accounts as standing exposure; warns when security info registration isn't
   protected. Prints the policy JSON that would fix it. It never edits a policy.
5. **The session race.** `race/sessions.py`, in minutes over a week: a simulated org whose
   people sign in to Entra, GitHub and AWS; some use device code for real (meeting rooms,
   headless hosts). A campaign phishes several people; each success gives tokens, and the
   attacker registers a device, often adds a method, takes GitHub and AWS sessions when the
   person has them, and uses all of it at intervals. Contenders:
   - `manual`: the person reports it, sometimes days later or never; the helpdesk resets the
     password;
   - `revoke`: on an alert, revoke sessions and reset the password, the common playbook;
   - `react-v8`: on `RFX-S-019` and `RFX-S-020`, the eviction plan in its order, in every
     provider, with status;
   - `blocked`: `react-v8` with device code sign-in blocked in Entra (GitHub and AWS can still
     be phished).

   Measures: people phished, hours the attacker had working access (median), uses after a reset,
   footholds left at the end, alerts on people who use device code for real, and hours until
   everything is evicted. Held-out seeds 111 to 120; `reflex race bench --release 8.0`; every
   race published.
6. **Arc and the showroom.** The bundle reads `sessions/`. A tenth view, **Sessions** (key 0):
   each person, what the attacker holds and each step's state; on a race, how long each
   foothold worked and when each reset happened. The showroom adds the session scoreboard and
   Arc on a session race.

### 28.3 Non-goals for v8.0

- **No new operation.** No session revoke, device delete, password reset or token revoke by
  Reflex. The allowlists stay as pinned at v1.0.0.
- **No content.** Reflex doesn't read mail, files or chats, or judge a page or a lure.
- **No other identity providers.** Okta and Google are a later version.

### 28.4 Safety rules for people's sign-ins

- Sign-in records are personal data. Outputs keep the person's principal name, networks and
  times the incident needs; nothing else from the record (no location, device OS or browser
  string beyond the user agent's product).
- Hostile text (device names, user agents, app names) is defanged; a device name is never used
  in a command except as a quoted argument.
- No token value is ever read: Reflex works from the session ID, hashed token, device ID and
  user ID the logs give.

### 28.5 Milestones

| # | Milestone | Build | Done when |
|---|---|---|---|
| **H1** | Scope | `sessions/signins.py`, `sessions/scope.py`, `reflex sessions scope`, fake logs with ground truth | Every labelled holding at its grade; missing sources are gaps |
| **H2** | Signals | people's sign-ins in Sense; `RFX-S-019`, `RFX-S-020`; policy rules | Fixtures raise each; benign corpora, including real device code users, raise none; earlier results unchanged |
| **H3** | Evict | `reflex sessions plan`, `mark`, `status` | Order enforced; status exits 9 on a reuse after eviction and on a gap, 0 when over |
| **H4** | Check | `reflex sessions check` | Exits 5 on the fixture policies and 0 on the fixed ones |
| **H5** | The session race | `race/sessions.py`, bench `--release 8.0`, `docs/results-v8.0.md` | Published and pinned; every race reproduces |
| **H6** | Arc and showroom | Sessions view, bundle, showroom section | The view renders a session race (browser check in the PR); page under 150 KB |
| **H7** | Gate and release | v8.0 gate; release notes; README | The v8.0 gate passes in CI |

### 28.6 v8.0 release gate

| Gate | Target |
|---|---|
| **Read-only** | Allowlists unchanged since v1.0.0 (pinned); nothing under `sessions/` makes a network call, imports a provider or runs a process |
| **Scope** | 100% of labelled holdings found at their grade; nothing Confirmed without an incident |
| **Signals** | Fixtures raise `RFX-S-019` and `RFX-S-020`; benign corpora raise neither; v1.0 to v7.0 results reproduce |
| **Evict** | No step can be marked before an earlier one; a reuse after eviction reopens; a missing log is a gap |
| **Check** | Exits 5 before and 0 after on the fixtures |
| **Honest** | Uses after a reset and alerts on real device code users are published; "Simulated" everywhere it applies |
| **Deterministic** | v1.0 to v7.0 results reproduce; v8.0 bench pinned |
| **Live** | Not measured. The release notes say so |

## 29. v9.0 Trust

**One line:** When the credential isn't a key but a trust: find every role a GitHub token can
mint into, notice when a subject that shouldn't mints, and close the trust before revoking what
it minted. By 2026 most cloud deploys had swapped stored keys for OpenID Connect. Attackers
followed: worms read OIDC tokens out of runner memory and traded them elsewhere (TanStack,
Miasma, ChainDrop), a stolen GitHub token ran a trusted workflow to AWS admin (UNC6426), and
trusts that name a repository by name trust whoever owns that name next. There is no key to
rotate. A responder that revokes the sessions and leaves the trust open is minted around in
minutes.

The research is in `docs/landscape-v9.md`.

| What responders do today | v9.0 answer |
|---|---|
| Don't know which roles GitHub can mint into, or for whom | **Map:** `reflex trust map` lists every AWS role and Entra application a GitHub token can reach, graded by how much of GitHub it accepts |
| Find out about a too-wide trust from an incident | **Check:** `reflex trust check` fails on a trust open to any repository, a whole owner, pull requests, or a repository that no longer exists |
| See a role session in the logs and miss whose token made it | **Signals:** `RFX-S-021` a subject the role has never seen; `RFX-S-022` a token exchanged outside the runners |
| Revoke the sessions and leave the trust open | **Close:** `reflex trust close` orders it: narrow the trust, then revoke what it minted, then review what those sessions made; `status` exits 9 until nothing re-mints |

v9.0 stays a simulation and fakes, and adds no operation. Revoking a role's sessions is the
Tier 1 action Reflex has had since v0.4; narrowing a trust policy or deleting a federated
credential is printed for a person to do.

### 29.1 What others do, and what v9.0 takes

See `docs/landscape-v9.md` for links. In short:
- CloudTrail's `AssumeRoleWithWebIdentity` carries the subject, audience and provider, and the
  session key it issued. Entra's service principal sign-ins name the federated credential used
  but not the subject presented. GitHub logs no token issuance.
- IAM refuses a GitHub trust without a `sub` condition only when the policy is written; older
  roles and `repo:ORG/*` still work. AWS and Google advise pinning numeric repository and owner
  IDs; GitHub's immutable subjects (from 2026-07-15) carry them.
- Taken: the trust map and check; two signals; an ordered close with proof; the trust race.
- Left: Google Cloud and other issuers (GitLab, Terraform Cloud); any new cloud operation.

### 29.2 Goals

1. **Map.** `reflex trust map --aws AUTH.json [--entra FICS.json] [--repos REPOS.json] --out
   trust/` writes `trust.json` and `trust.md`.
   - AWS: the role list from `aws iam get-account-authorization-details --filter Role`
     (`RoleDetailList`: `RoleName`, `Arn`, `AssumeRolePolicyDocument`, the attached and inline
     policies' names). A statement that allows `sts:AssumeRoleWithWebIdentity` to the provider
     `token.actions.githubusercontent.com` is a GitHub trust; others are listed, not graded.
   - Entra: each application's federated identity credentials (`issuer`, `subject`,
     `audiences`, or `claimsMatchingExpression`), as `az ad app federated-credential list`
     prints them, gathered into one file per tenant (`docs/trust.md` says how).
   - Repositories (optional): the owner's repositories with their numeric IDs and visibility,
     from `gh api`. Without it, which repositories a pattern reaches is Unknown.
   - Each trust gets a **reach**: `any` (no `sub` condition, or only a wildcard), `owner`
     (every repository of an owner, including ones made tomorrow), `repo` (any branch, tag,
     environment or pull request of one repository), `unknown` (a customised subject), or
     `exact` (named branches, tags or environments). And **flags**: `pull-request` (accepts the
     `pull_request` subject), `by-name` (subjects by name with no `repository_id` or
     `repository_owner_id` condition: recyclable), `dangling` (names a repository the inventory
     doesn't have), `no-aud` (no audience condition) and `wildcard` (a flexible Entra
     credential with `*` or `?`).
   - Each trust lists what it grants: the role's policy names, or the application.
2. **Check.** `reflex trust check --dir trust/` fails (exit 5) on any trust whose reach is
   `any` or `owner`, or that is flagged `pull-request` or `dangling`; warns on `by-name`, `no-aud` and
   `wildcard`. For each it prints the narrowed condition block: the subjects it names today,
   made exact, and the IDs to pin when the inventory gives them. It never edits a policy.
3. **Signals.** Sense reads `AssumeRoleWithWebIdentity` as a credential event of the role.
   - `RFX-S-021`, new subject: a role's web identity exchange whose subject it has never seen
     before the window (the baseline learns each role's subjects). High when the subject's
     owner is one the role has never seen, or the subject is `pull_request`; medium for a new
     branch, tag or environment of a repository it knows. No baseline for the role: high only
     when the owner isn't one the config lists under `github.owners`; otherwise nothing.
   - `RFX-S-022`, exchanged off the runners: a GitHub subject's exchange from an address
     outside GitHub's Actions ranges (`meta.json`, exported from GitHub's meta endpoint) and
     outside the networks listed for self-hosted runners. High. With no `meta.json`, nothing is
     raised and Sense names the gap.
   - The session each exchange issued is followed like any role session, so `RFX-S-004` and the
     lineage see what it did and made.
   - The example policy contains the role's sessions (`aws.revoke_role_sessions`) on
     `RFX-S-022` and asks a person on `RFX-S-021`: a new branch deploying is normal.
4. **Close.** `reflex trust close --dir trust/ [LOGS...]` writes `close.md` and `close.json`,
   per trust, in the order that holds:
   - AWS: narrow the trust policy (the statement to write), then revoke the role's sessions
     issued before it, then review what those sessions made (users, keys, roles, trusts) from
     the logs.
   - Entra: delete or narrow the federated credential, then review the application's sign-ins
     after its last legitimate use. Its tokens can't be revoked: the plan says when they
     expire. TODO(verify) the access token lifetime for a federated client credential.
   - `reflex trust mark --dir trust/ STEP` refuses a step while an earlier one is open.
   - `reflex trust status --dir trust/ LOGS...` exits 9 while a closed trust is exchanged again
     by a subject it no longer allows, a session issued before the revoke is used after it, or
     a provider has no logs after the last mark (a gap). Exits 0 when the trust holds.
5. **The trust race.** `race/trust.py`, in minutes over three days: an org with repositories
   and roles trusted by GitHub at mixed reach (some `owner`, some `repo` with pull requests,
   some `exact`, a few `by-name` for repositories since deleted). Attackers:
   - `token`: holds a stolen GitHub token with write to one repository and runs workflows on a
     new branch to mint into every role that accepts it;
   - `scrape`: steals an OIDC token from a pull request run and exchanges it from its own
     network;
   - `squat`: registers a deleted repository's name and mints into the roles that still trust
     it.

   Once in, each attacker makes footholds (an access key, a new role, a trust to its own
   owner). Contenders:
   - `manual`: rotate the stolen GitHub token and every stored key; trusts stay as they are;
   - `revoke`: on an alert, revoke the role's sessions (v8.0's behaviour); the trust stays open;
   - `react-v9`: on `RFX-S-021` or `RFX-S-022`, close in order: narrow, revoke, review;
   - `narrowed`: `react-v9` with every trust passing `reflex trust check` before the race.

   Measures: roles reached, hours of working cloud access (median), mints after a revoke,
   footholds left at the end, alerts on legitimate deploys (a new branch, a new repository),
   and hours until closed. Held-out seeds 111 to 120; `reflex race bench --release 9.0`; every
   race published.
6. **Arc and the showroom.** The bundle reads `trust/`. An eleventh view, **Trust** (key T):
   each trust, its reach and flags, who minted through it and each close step's state; on a
   race, when each role was reached and when each trust was closed. The showroom adds the trust
   scoreboard and Arc on a trust race.

### 29.3 Non-goals for v9.0

- **No new operation.** Reflex never edits a trust policy, deletes an OIDC provider or a
  federated credential, or changes a repository setting. The allowlists stay as pinned at
  v1.0.0.
- **No other issuers or clouds.** GitLab, Terraform Cloud and Google Cloud's workload identity
  federation are a later version.
- **No token values.** Reflex never reads, stores or asks for an OIDC token; it works from the
  subject, audience and session key IDs the logs give.

### 29.4 Safety rules for trusts

- A subject, role name or credential name from a log is hostile text: defanged in reports and
  used in a printed command only as a quoted argument.
- The narrowed condition Reflex prints only removes reach: every subject it allows was already
  allowed. A test proves it for every fixture.
- A subject Reflex can't parse (a customised `sub`) is shown as given and graded Unknown,
  never treated as benign.

### 29.5 Milestones

| # | Milestone | Build | Done when |
|---|---|---|---|
| **K1** | Map and check | `trust/` package, `reflex trust map`, `reflex trust check`, fixtures with labelled reach | Every labelled trust at its reach and flags; check exits 5 on the fixtures and 0 on the narrowed ones; every narrowing only removes reach |
| **K2** | Signals | web identity exchanges in Sense; `RFX-S-021`, `RFX-S-022`; policy rules | Fixtures raise each; benign corpora (new branches, self-hosted runners) raise neither; earlier results unchanged |
| **K3** | Close | `reflex trust close`, `mark`, `status` | Order enforced; status exits 9 on a re-mint and on a gap, 0 when held |
| **K4** | The trust race | `race/trust.py`, bench `--release 9.0`, `docs/results-v9.0.md` | Published and pinned; every race reproduces |
| **K5** | Arc and showroom | Trust view, bundle, showroom section | The view renders a trust race (browser check in the PR); pages under 150 KB |
| **K6** | Gate and release | v9.0 gate; release notes; README | The v9.0 gate passes in CI |

### 29.6 v9.0 release gate

| Gate | Target |
|---|---|
| **Read-only** | Allowlists unchanged since v1.0.0 (pinned); nothing under `trust/` makes a network call, imports a provider or runs a process |
| **Map** | 100% of labelled trusts at their reach and flags; every printed narrowing only removes reach |
| **Signals** | Fixtures raise `RFX-S-021` and `RFX-S-022`; benign corpora raise neither; v1.0 to v8.0 results reproduce |
| **Close** | No step can be marked before an earlier one; a re-mint after closing reopens; a missing log is a gap |
| **Honest** | Mints after a revoke and alerts on legitimate deploys are published; "Simulated" everywhere it applies |
| **Deterministic** | v1.0 to v8.0 results reproduce; v9.0 bench pinned |
| **Live** | Not measured. The release notes say so |

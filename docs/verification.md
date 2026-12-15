# API details checked against vendor docs

Every API detail Reflex relies on was checked against current vendor documentation on
**2026-12-11**. This page lists what was confirmed, what was wrong and fixed, and what is still
`TODO(verify)`: those are details the docs don't state, which only a lab run can settle.

Checked against docs is not the same as checked against a live account. See
[ADR-0003](adr/0003-ship-v0.1-on-synthetic-fixtures.md).

## Fixed in v0.1.1

| Provider | What was wrong | Now | Source |
|---|---|---|---|
| Entra | Activity Log was filtered with `caller eq '…'`, which the API doesn't allow ("No other syntax is allowed") | Filter by time only, match the caller in Reflex: app ID, service principal object ID or the `appid` claim | [Activity Logs - List](https://learn.microsoft.com/en-us/rest/api/monitor/activity-logs/list) |
| Entra | Audit names compared exactly; real logs write "Update application – Certificates and secrets management " with an en dash and trailing space, the docs a hyphen | Names normalised for case, spaces and dashes | [Audit activities](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) |
| Entra | PIM role assignments ("Add eligible member to role in PIM completed (permanent)") weren't recognised | Matched by prefix | same |
| Entra | Retention said "about 30 days" | 30 days with P1/P2, 7 days on Free | [Data retention](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention) |
| Entra | Resource Graph api-version 2022-10-01 | 2024-04-01 (latest GA) | [Resources](https://learn.microsoft.com/en-us/rest/api/azureresourcegraph/resourcegraph/resources/resources) |
| Entra | Key Vault access policies read even on RBAC vaults, which ignore them | Vaults with `enableRbacAuthorization` skipped | [Vault ARM schema](https://learn.microsoft.com/en-us/azure/templates/microsoft.keyvault/vaults) |
| GitHub | `deploy_key.create`, `repository_secret.create`, `org_secret.create` aren't audit actions | `public_key.create` (a deploy key when it names a repo), `repo.create_actions_secret`, `org.create_actions_secret`, plus `environment.create_actions_secret` | [Org audit events](https://docs.github.com/en/enterprise-cloud@latest/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization) |
| GitHub | `oauth_authorization.create` is only in a user's security log | Replaced with `oauth_application.create`; added `personal_access_token.access_granted` | same |
| GitHub | Next moves revoked `pat_ids[]` with the audit `token_id` | Uses the grant `id` of the matched fine-grained token, and only when one matched | [Fine-grained PATs](https://docs.github.com/en/rest/orgs/personal-access-tokens) |
| GitHub | `/credentials/revoke` was shown through `gh api`, which authenticates; GitHub returns 403 for authenticated calls | `curl` without auth; notes the 60/hour limit and that `ghs_` tokens aren't accepted | [Revoke credentials](https://docs.github.com/en/rest/credentials/revoke) |
| GitHub | Token list filtered with `owner[]`, an undocumented encoding | Listed in full, filtered by owner in Reflex; a failure explains only GitHub Apps may call it | [Fine-grained PATs](https://docs.github.com/en/rest/orgs/personal-access-tokens) |
| AWS | Dates parsed in one form; IAM `createDate` has no comma after the year | Both "Jul 18, 2014, 4:07:39 PM" and "Jul 19, 2023 9:25:09 PM" | [IAM CloudTrail examples](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html) |
| AWS | Streaming calls log an extra `AwsServiceEvent` record with the same name | Only `AwsApiCall` records count | [Bedrock CloudTrail](https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html) |
| AWS | Reach said SCPs aren't evaluated | SimulatePrincipalPolicy includes SCPs; it doesn't fetch resource policies, support RCPs or evaluate session policies | [SimulatePrincipalPolicy](https://docs.aws.amazon.com/IAM/latest/APIReference/API_SimulatePrincipalPolicy.html) |
| AWS | Catalog lacked streamed Bedrock calls | Added `bedrock:InvokeModelWithResponseStream`; all 25 action names checked | [Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html) |

## Confirmed as built

- **AWS:** LookupEvents limits (2 requests per second per account per region, 90 days,
  MaxResults 50, one lookup attribute, management events only); `AKIA` long-term and `ASIA`
  temporary keys; GetAccessKeyInfo returns the owning account; AssumeRole's
  `responseElements.credentials.accessKeyId` and `assumedRoleUser.arn`.
- **Entra:** `passwordCredentials[].hint` is the first 3 characters; sign-in error codes
  7000215, 7000222 and 700027; `AADServicePrincipalSignInLogs` has
  `ServicePrincipalCredentialKeyId`; Activity Log keeps 90 days on api-version 2015-04-01; all 13
  audit names exist.
- **GitHub:** audit search by `hashed_token` (base64 SHA-256); search returns no Git events;
  180 days for web and API events, 7 for Git; `token_id` in a token listing matches audit events;
  the `GitHub-Authentication-Token-Expiration` header; token prefixes; the org membership roles.

## Checked for v0.2 Sense (2026-12-11)

- **Bedrock CloudTrail** ([logging-using-cloudtrail](https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html)):
  `InvokeModel`, `InvokeModelWithResponseStream`, `Converse` and `ConverseStream` are management
  events on `bedrock.amazonaws.com`. `InvokeModelWithBidirectionalStream` and `StartAsyncInvoke`
  are data events, so a trail without a data-event selector won't show them. Streaming calls add an
  `AwsServiceEvent` completion record with the same name, which Sense skips. The model-access calls
  (`ListFoundationModelAgreementOffers`, `PutUseCaseForModelAccess`,
  `CreateFoundationModelAgreement`, `GetFoundationModelAvailability`) are documented API
  operations ([model access](https://docs.aws.amazon.com/bedrock/latest/userguide/model-access.html)).
- **bedrock-mantle** ([logging-cloudtrail-mantle](https://docs.aws.amazon.com/bedrock/latest/userguide/logging-cloudtrail-mantle.html)):
  its own event source; all inference is the data event `CreateInference`.
- **Known gaps for RFX-S-005:** inference logged only as data events is Unknown when the trail has
  no data-event selector, never "no use". Most models now turn on at first use, so the
  enablement events may never appear. A Bedrock bug in July and August 2024 logged failed calls
  without `errorCode` ([Sysdig](https://sysdig.com/blog/bedrock-slip-sysdig-trt-discovers-cloudtrail-logging-missteps)),
  so a missing error code doesn't prove a call succeeded.
- **STS issuers:** `AssumeRole`, `AssumeRoleWithSAML`, `GetSessionToken` and `GetFederationToken`
  return `credentials.accessKeyId` in `responseElements`.

## Still `TODO(verify)` (needs a lab)

| Where | Question the docs don't answer |
|---|---|
| `providers/entra.py` | Whether client-secret sign-ins fill `servicePrincipalCredentialKeyId` (docs say "key credential") |
| `providers/entra.py` | Whether Activity Log `caller` is the app ID or the object ID (Reflex accepts both) |
| `providers/entra.py` | `properties.roleName` in Resource Graph, and whether built-in role IDs differ by subscription prefix between assignment and definition |
| `providers/entra.py` | Key Vault access-policy paths inside Resource Graph's `resources` table |
| `intake.py` | The "Q~" client-secret layout (a community pattern, not documented by Microsoft) |
| `providers/github.py` | The expiry header's value format; `actor_ip` field name; that fine-grained tokens omit `X-OAuth-Scopes`; that `pat_ids` takes the grant `id` |
| `providers/aws_trace.py` | CloudTrail field names for CreateAccessKey and the GetSessionToken expiry format (no AWS example exists) |
| `sense/detectors.py` | `PutFoundationModelEntitlement` as a CloudTrail event name: an IAM action, reported in logs only by third-party LLMjacking research |
| `sense/detectors.py` | Whether a Bedrock API key call carries `additionalEventData.callWithBearerToken` on `bedrock.amazonaws.com` (documented only for `bedrock-mantle`) |
| `sense/logs.py` | That `AssumeRoleWithWebIdentity` records carry `responseElements.credentials.accessKeyId` |
| `sense/logs.py` | Entra directory audits: the activity name for a secret added to an app, and the `KeyDescription` property's shape (v2.0 lineage) |
| `sense/logs.py` | GitHub audit-log fields naming a new deploy key (`fingerprint`) and webhook (`hook_id`) |
| `sense/logs.py` | The identity that attaches `AWSCompromisedKeyQuarantineV3` in CloudTrail; v3.0 trusts only an AWS service identity (`type` AWSService or an AWS `invokedBy`) |
| `sense/logs.py` | v3.0 impairments: CloudTrail's event name for a bucket lifecycle change (`PutBucketLifecycle`), CloudTrail Lake event names, and the `enable` and `action` request fields of GuardDuty `UpdateDetector` and `CreateFilter` |
| `sense/detectors.py` | v3.0: GitHub audit log action names for turning secret scanning, push protection and audit log streaming off |
| `sense/logs.py` | v3.0 footholds: Lambda's versioned `AddPermission` event name, the Identity Center event source for `CreateAccountAssignment`, `GetWebIdentityToken`'s event name, `ModifyInstanceAttribute`'s `disableApiTermination` shape, Entra audit activity names (app role assignment, consent, federation, federated credential), and GitHub audit actions for members, runners and app installs |
| `intake.py` | v3.0: OpenAI key formats (project, service account, admin, the legacy `T3BlbkFJ` marker), Google API key length, Hugging Face token length |
| `ai_keys.py` | v3.0: each vendor's console paths for revoking a key and reading its usage |
| `mcp.py` | v3.0: the MCP protocol versions clients send, and the `initialize` and `tools/call` result shapes |
| `.github/workflows/release.yml` | v3.0: `actions/attest` v4.2.2's inputs and permissions were read from its README and `action.yml` (2026-12-14); `gh attestation verify`'s flags from `gh` itself. Not yet run: the first attested build is v3.0.0's |
| `sense/integrity.py` | v3.0: that a digest's `hashValue` covers the uncompressed log file, and the digest file's field names; the RSA signature is not checked |
| `sense/inputs.py` | The AWS Health event type for an exposed key and where its key ID is: AWS documents neither; Reflex follows AWS's sample (`eventMetadata.publicKey`) |
| Lab | How long Event history takes to show a call (AWS documents about 5 minutes only for trail delivery) |

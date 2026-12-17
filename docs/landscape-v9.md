# Landscape for v9.0: trusts that mint credentials without a key

Research behind BUILD_PLAN section 29, December 2026. Field and event names were checked against
vendor docs on 2026-12-17. Where a claim rests only on news or a third party it says
**secondary**. Where a doc didn't say, the code carries `TODO(verify)`.

## What changed in 2026

**The credential stopped being a key.** For five years the advice for CI was "replace the
stored key with OpenID Connect": the workflow asks GitHub for a short-lived token, and AWS,
Entra or Google trusts it. Reflex's own heal stage (v0.5) recommends it. By 2026 most cloud
deploys work that way, and attackers followed. The thing to steal is now the *right to mint*:
a role whose trust policy accepts more of GitHub than it should, a repository it trusts, or a
token taken from a runner's memory and traded for credentials somewhere else.

1. **Supply chain worms traded OIDC tokens for publish rights and cloud access.**
   - TanStack (May 2026): a `pull_request_target` workflow let an attacker read an OIDC token
     from the runner's memory and exchange it for npm publish rights. 84 artifacts across 42
     packages in six minutes ([Zscaler ThreatLabz](https://www.zscaler.com/blogs/security-research/shai-hulud-campaign-evolution-miasma-hades-and-ai-scanner-evasion)).
   - "Miasma" (June 2026): 32 packages under one npm scope stole `ACTIONS_ID_TOKEN_REQUEST_TOKEN`
     with the runtime token, and cloud instance credentials besides
     ([Microsoft](https://www.microsoft.com/en-us/security/blog/2026/06/02/preinstall-persistence-inside-red-hat-npm-miasma-credential-stealing-campaign/)).
   - ChainDrop (August 2026): 444 packages published through OIDC trusted publishing in under
     four hours ([StepSecurity](https://www.stepsecurity.io/blog/chaindrop-npm-worm)).
2. **A stolen token reached AWS admin through a trusted workflow.** UNC6426 (reported March
   2026) used a GitHub token stolen in the nx compromise to run a workflow whose role
   CloudFormation could use, and made an administrator role
   ([The Hacker News](https://thehackernews.com/2026/03/unc6426-exploits-nx-npm-supply-chain.html)).
   That the role's subject scoping was too broad is **secondary**
   ([CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-oidc-trust-chain-abuse-cloud-takeover-2026/)).
3. **Subjects can be recycled.** A trust that names a repository by name trusts whoever owns
   that name next. "Sub:jugation" (fwd:cloudsec, June 2026) studied namespace recycling across
   GitHub, GitLab and Terraform Cloud
   ([talk](https://pretalx.com/fwd-cloudsec-2026/talk/JYPF9M/)). GitHub's answer, subjects with
   immutable owner and repository IDs, was first shipped with a `-` delimiter that let
   attackers pre-register colliding names. It was pulled within the hour and relaunched with
   `@` ([Boost Security](https://labs.boostsecurity.io/articles/sleeper-squats-github-oidc-immutable-subject-claim)).
   Microsoft now warns about "subject recycling" and "dangling federated identity credentials"
   ([mutable subjects](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-federated-credential-mutable-subjects)).
4. **Broad trusts are common and old ones are unguarded.** Datadog Security Labs found
   assumable roles trusting all of GitHub across hundreds of accounts, one of them a government
   role whose `sub` check vanished through a duplicated Terraform key
   ([No keys attached](https://securitylabs.datadoghq.com/articles/exploring-github-to-aws-keyless-authentication-flaws/)).
   IAM now refuses a GitHub trust without a `sub` condition, or with only a wildcard, but only
   "when the trust policy is created or updated": roles made earlier still work, and
   `repo:ORG/*` passes the check
   ([IAM: create a role for OIDC](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html)).

## What each provider records

| Provider | Record | What it gives | What it doesn't |
|---|---|---|---|
| AWS | CloudTrail `AssumeRoleWithWebIdentity` in the role's account ([IAM and CloudTrail](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)) | `userIdentity.type` `WebIdentityUser`, `userIdentity.userName` (the subject), `userIdentity.identityProvider`; `requestParameters.roleArn`, `roleSessionName`; `responseElements.subjectFromWebIdentityToken`, `audience`, `provider`, `assumedRoleUser.arn`, `credentials.accessKeyId` (the session key); `sourceIPAddress` | Some unauthenticated web identity requests "might not be logged": a refused exchange can be missing, so its absence is a gap |
| Entra | Service principal sign-ins ([signIn](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-beta)) | `clientCredentialType` `federatedIdentityCredential`, `federatedCredentialId`, `servicePrincipalId`, `ipAddress` | The presented subject and issuer. Reflex can say which credential was used, never which repository used it |
| GitHub | Audit log | `workflows.prepared_workflow_job` (a job started, with the secrets it was given), via API, streaming or export | No event records an OIDC token being issued ([audit log events](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/audit-log-events-for-your-enterprise)). The AWS record is the source of truth |

## Subjects and conditions

- GitHub subjects ([OIDC reference](https://docs.github.com/en/actions/reference/security/oidc)):
  `repo:ORG/REPO:environment:NAME`, `repo:ORG/REPO:pull_request` (a job with no environment),
  `repo:ORG/REPO:ref:refs/heads/BRANCH`, `repo:ORG/REPO:ref:refs/tags/TAG`. A `:` inside a
  value becomes `%3A`.
- Immutable subjects: `repo:OWNER@OWNER-ID/REPO@REPO-ID:…`, the default for repositories created,
  renamed or transferred after 2026-07-15
  ([changelog](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/)).
  Older repositories keep the name form unless they opt in.
- An organisation or repository can customise the subject (`include_claim_keys`); a customised
  subject replaces the default form. Reflex can't know a customisation from logs, so a subject
  it can't parse is shown as given and graded Unknown, never benign.
- AWS condition keys include `token.actions.githubusercontent.com:sub`, `:aud`,
  `:repository_id`, `:repository_owner_id`, `:job_workflow_ref`, `:environment` and `:ref`.
  AWS advises pinning the immutable IDs
  ([IAM condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html)).
- Entra federated identity credentials name an issuer, one exact `subject` and audiences. The
  preview "flexible" form replaces `subject` with a `claimsMatchingExpression` that allows
  wildcards ([flexible FICs](https://learn.microsoft.com/entra/workload-id/workload-identities-flexible-federated-identity-credentials)).
- Pull requests: `pull_request_target` runs with the base repository's context and a write
  token, even for forks (GitHub workflow syntax docs). Whether a fork's `pull_request` run can
  get `id-token: write` depends on a repository setting; Reflex treats a trust that accepts the
  `pull_request` subject as reachable by anyone who can open a pull request run, and says so.

## What v9.0 takes, and what it leaves

- **Taken:**
  - the trust map: every AWS role and Entra application a GitHub token can mint into, graded by
    how much of GitHub it accepts;
  - two signals:
    - a subject a role has never seen;
    - an exchange from outside the runners;
  - a close plan whose order holds: narrow the trust, then revoke what it minted;
  - the trust race.
- **Left:**
  - Google Cloud. Google already disables exposed service account keys by default, and its
    workload identity federation needs its own audit log work. It is a later version, with
    GitLab and Terraform Cloud issuers.
  - Any new cloud operation. Reflex never edits a trust policy or deletes a federated
    credential; it prints the change for a person to make.

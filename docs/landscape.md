# Landscape: what others do about leaked credentials

Research for v2.0 (BUILD_PLAN section 22), done 2026-12-14 from public pages. Vendor claims
are as the vendors state them; nothing here was run. Each section ends with what Reflex took
and what it left.

## AWS's own response

When AWS finds an access key in a public place, such as a public GitHub repository, it:
- attaches the managed policy `AWSCompromisedKeyQuarantineV3` to the user, which denies a set
  of actions attackers commonly use;
- sends an AWS Health event, `AWS_RISK_CREDENTIALS_EXPOSED`, which EventBridge can route;
- opens a support case.

Unit 42 measured the quarantine policy attached 10 seconds after a push to public GitHub. The
quarantine does not switch the key off, and AWS asks customers to rotate the key and not to
remove the policy. One practitioner reports seeing the event arrive as
`AWS_RISK_IAM_QUARANTINE` instead, so the exact event type is marked to verify.

- [AWSCompromisedKeyQuarantineV3, AWS managed policy reference](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AWSCompromisedKeyQuarantineV3.html)
- [Unit 42: detecting exposed AWS IAM credentials](https://unit42.paloaltonetworks.com/detecting-exposed-aws-iam-credentials/)
- [How AWS responds to exposed credentials (AWS re:Post)](https://repost.aws/articles/ARoBXj63rWSt2Ww7XKlVV72g/how-aws-responds-to-exposed-credentials-and-how-you-can-protect-your-account)
- [aws-samples/notify-and-remediate-exposed-access-key](https://github.com/aws-samples/notify-and-remediate-exposed-access-key)
- Detection rules for the quarantine attachment: [Datadog](https://docs.datadoghq.com/security/default_rules/cloudtrail-aws-compromised-key-quarantine-policy-attached), [Elastic](https://www.elastic.co/guide/en/security/current/aws-iam-compromisedkeyquarantine-policy-attached-to-user.html)

**Taken:** both signals feed `RFX-S-007`. They arrive at leak time, not at use time: the
earliest signal a defender gets. **Left:** the quarantine is not containment, and Reflex
doesn't treat it as such.

## How fast leaked keys are used

| Study | Time from public push to first use |
|---|---|
| Truffle Security, canary keys | discovered in 47 s, first API calls within 4 min |
| Orca Security, 2023 honeypot report | about 2 min |
| Unit 42, EleKtra-Leak (2023) | about 5 min; more than 400 calls in 7 min |

- [Truffle Security: anatomy of a GitHub secret leak](https://trufflesecurity.com/research/secret-detection/anatomy-github-secret-leak-commit-to-compromise)
- [Orca Security 2023 honeypotting report](https://orca.security/wp-content/uploads/2023/06/Orca-Security-2023-Honeypotting-in-the-Cloud-Report-Attacker-Tactics-and-Techniques-Revealed.pdf)
- [EleKtra-Leak (Dark Reading)](https://www.darkreading.com/cloud-security/elektra-leak-attackers-harvest-aws-cloud-keys-github-campaign)

**Taken:** the race's public-route delays (BUILD_PLAN 22.4), swept across this range.

## Open-source responders

| Project | What it does |
|---|---|
| KeyNuker | Scans public GitHub activity of an org's members and deletes leaked AWS keys |
| AWSKeyLockdown | Disables keys AWS flagged as compromised |
| GSSAR | Revokes secrets flagged by GitHub secret scanning |
| aws_ir | `key_compromise` disables a key |
| AWS Kill Switch | Locks down accounts and roles |

- [KeyNuker](https://github.com/tleyden/keynuker), [GSSAR](https://github.com/NickLiffen/GSSAR), [AWS Kill Switch (Help Net Security)](https://www.helpnetsecurity.com/2023/11/27/aws-kill-switch-open-source-incident-response-tool/)

**Taken:** act on the report, not on use. **Left:** deleting keys (Reflex's actions are
reversible), and acting without scope, caps, a ratify window or undo.

## GitHub secret scanning

`GET /orgs/{org}/secret-scanning/alerts` lists an org's alerts, filterable by `state` and
`resolution`; it needs an org admin or security manager. Newer API versions can hide the
secret's value.

- [GitHub REST API: secret scanning](https://docs.github.com/en/rest/secret-scanning/secret-scanning)

**Taken:** a saved copy of that JSON is a third scanner format. An AWS key's ID is kept; a
GitHub token is hashed in memory, as for gitleaks and TruffleHog reports, and dropped.
Resolved alerts are skipped. **Left:** live polling (no lab, needs an org admin).

## Entra: credentials added to an app

The directory audit activity "Update application – Certificates and secrets management" records
a credential added to an app registration. Microsoft's security operations guide rates added
credentials as high risk; Elastic and Datadog ship rules for it.

- [Microsoft Entra security operations guide for applications](https://learn.microsoft.com/entra/architecture/security-operations-applications)
- [Microsoft Entra audit log activities](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Elastic: Entra ID application credential modified](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/integrations/azure/persistence_entra_id_application_credential_modification)

**Taken:** Sense reads directory audits, so lineage can see the secret an attacker adds.

## Least privilege from activity

IAM Access Analyzer generates a policy from up to 90 days of CloudTrail, as a starting point
to review. Repokid and iamlive work in the same direction.

- [IAM Access Analyzer policy generation](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html)

**Taken:** Shrink computes the same kind of policy offline from the logs Reflex already
reads, and the race measures what it would have denied an attacker. **Left:** applying it.

## Analysing a leaked key's permissions

TruffleHog Analyze maps a key's permissions by making calls with the key itself.

- [TruffleHog: analyze secrets](https://docs.trufflesecurity.com/analyzers)

**Left:** Reflex never uses the leaked credential to investigate (v0.1); it uses its own
read-only identity.

## Attack emulation

Stratus Red Team detonates cloud attack techniques; Grimoire records the CloudTrail they
produce.

- [Grimoire](https://securitylabs.datadoghq.com/articles/announcing-grimoire/), [Stratus Red Team](https://github.com/datadog/stratus-red-team)

**Taken:** the race plans are labelled with the closest technique, so recorded logs can replace
them when a lab exists. **Left:** real detonation.

## Detection formats

- **Sigma:** a rule needs `title`, `logsource` and `detection` with a `condition`; SigmaHQ's
  conventions add `id`, `status`, `level` and more. [SigmaHQ conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/sigmahq_conventions.md)
- **OCSF:** the schema behind Security Lake and Security Hub findings.

**Taken:** a Sigma export for the detectors a single-record rule can express, and OCSF output
for alerts. **Left:** forcing stateful detectors into one rule.

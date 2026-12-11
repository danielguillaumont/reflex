# Reflex case RFX-20261211-a1b2

AWS access key `AKIA…MPLE` · `sha256:0000000000000000` · built 2026-12-11 10:33:00 UTC by Reflex 0.1.0.dev0 (replay)

> **Synthetic data:** built from a fixture, not from a real account.

**AKIA…MPLE belongs to IAM user legacy-ci-deployer in 111111111111. ACTIVE.**

**Reach: 2 Tier-0 permission(s) (iam:CreateAccessKey, sts:AssumeRole).**

**After the leak (10:02 UTC): 13 call(s) from 1 new network(s), 1 created.**

## Next moves

Reflex v0.1 never runs these. Review, then run them yourself.

```
aws iam update-access-key --user-name legacy-ci-deployer --access-key-id AKIA000000001EXAMPLE --status Inactive
```

## Findings

| ID | Severity | Finding | Detail |
|---|---|---|---|
| `RFX-E-002` | critical | Used after the leak from a network never seen before | 13 call(s) after the leak from 1 new network(s): 203.0.113.77 |
| `RFX-E-003` | critical | Created a child credential or identity | 1 created: access_key. Contain these too. |
| `RFX-E-001` | high | Credential is still active | AKIA…MPLE can still be used. Contain it first. |
| `RFX-E-004` | high | Can reach a Tier-0 permission | 2 Tier-0 permission(s): iam:CreateAccessKey, sts:AssumeRole |
| `RFX-E-005` | high | Enumeration burst: many denied calls across services in seconds | burst 1: 12 calls in 22s, 8 denied, 6 services. This is the machine-speed pattern of agentic tools. |
| `RFX-E-006` | medium | Long-lived credential | Created 400 days ago with no expiry. Replace it with a short-lived credential. |
| `RFX-C-001` | info | Log source missing: cloudtrail:data-events | No trail or Lake given; S3 object reads are unknown. |

## Timeline

15 suspect event(s): 2 before the leak, 13 after. Window 2026-09-12 10:00:00 UTC to 2026-12-11 10:33:00 UTC.

- Burst 1: 12 calls in 22s from 2026-12-11 10:07:00 UTC, 8 denied, 6 services.

| Time (UTC) | Phase | Action | Target | Result | Network | User agent |
|---|---|---|---|---|---|---|
| 2026-12-11 10:00:00 | before_leak | `s3:ListBuckets` |  | success | 198.51.100.10 | aws-cli/2.30 |
| 2026-12-11 10:00:10 | before_leak | `s3:ListBuckets` |  | success | 198.51.100.10 | aws-cli/2.30 |
| 2026-12-11 10:07:00 | after_leak | `iam:List0` |  | success | 203.0.113.77 **(new)** | python-requests/2.32 |
| 2026-12-11 10:07:02 | after_leak | `s3:List1` |  | denied | 203.0.113.77 **(new)** | python-requests/2.32 |
| 2026-12-11 10:07:04 | after_leak | `ec2:List2` |  | denied | 203.0.113.77 **(new)** | python-requests/2.32 |
| 2026-12-11 10:07:06 | after_leak | `lambda:List3` |  | success | 203.0.113.77 **(new)** | python-requests/2.32 |
| 2026-12-11 10:07:08 | after_leak | `secretsmanager:List4` |  | denied | 203.0.113.77 **(new)** | python-requests/2.32 |
| 2026-12-11 10:07:10 | after_leak | `kms:List5` |  | denied | 203.0.113.77 **(new)** | python-requests/2.32 |
| 2026-12-11 10:07:12 | after_leak | `iam:List6` |  | success | 203.0.113.77 **(new)** | python-requests/2.32 |
| 2026-12-11 10:07:14 | after_leak | `s3:List7` |  | denied | 203.0.113.77 **(new)** | python-requests/2.32 |
| 2026-12-11 10:07:16 | after_leak | `ec2:List8` |  | denied | 203.0.113.77 **(new)** | python-requests/2.32 |
| 2026-12-11 10:07:18 | after_leak | `lambda:List9` |  | success | 203.0.113.77 **(new)** | python-requests/2.32 |
| 2026-12-11 10:07:20 | after_leak | `secretsmanager:List10` |  | denied | 203.0.113.77 **(new)** | python-requests/2.32 |
| 2026-12-11 10:07:22 | after_leak | `kms:List11` |  | denied | 203.0.113.77 **(new)** | python-requests/2.32 |
| 2026-12-11 10:09:00 | after_leak | `iam:CreateAccessKey` | legacy-ci-deployer | success | 203.0.113.77 **(new)** | python-requests/2.32 |

## Reach

| Permission | Scope | Via | Grade | Tier-0 |
|---|---|---|---|---|
| `iam:CreateAccessKey` | * | direct | confirmed | yes |
| `sts:AssumeRole` | arn:aws:iam::111111111111:role/lab-ops-readonly | trust policy | confirmed | yes |
| `s3:GetObject` | arn:aws:s3:::lab-bucket/* | direct | possible |  |

## Created by this credential

| Kind | ID | Created | By | Still exists |
|---|---|---|---|---|
| access_key | `AKIA000000002EXAMPLE` | 2026-12-11 10:09:00 UTC | `iam:CreateAccessKey` | yes |

## Coverage

| Source | Available | Retention | Covers from | Newest event | Note |
|---|---|---|---|---|---|
| cloudtrail:LookupEvents | yes | 90 days | 2026-09-12 10:00:00 UTC | 2026-12-11 10:09:00 UTC |  |
| cloudtrail:data-events | NO |  |  |  | No trail or Lake given; S3 object reads are unknown. |

## Evidence

1 responder event(s) kept apart from the suspect timeline. Every API call Reflex made is in `ledger.jsonl`, hash-chained; check it with `reflex verify`.

# Interop

v2.0 lets other tools use what Reflex finds. Neither feature makes a cloud call.

## OCSF findings

```bash
reflex sense logs/*.json --format ocsf
```

Besides `alerts.jsonl` and `alerts.md`, Sense writes `alerts.ocsf.jsonl`: one OCSF Detection
Finding per alert (class 2004, category 2, activity 1 Create, schema 1.10.0), for a SIEM or data
lake that reads OCSF.

| OCSF | From the alert |
|---|---|
| `time` | the first signal, in milliseconds |
| `severity_id`, `severity` | info 1, warning 2, medium 3, high 4, critical 5 |
| `status_id` | 1 New |
| `message` | the first reason |
| `finding_info.uid` | the alert ID (`RFX-A-…`) |
| `finding_info.title`, `desc`, `types` | the detectors' names, every reason, the detector IDs |
| `finding_info.first_seen_time`, `last_seen_time` | the first event and the last signal |
| `metadata.product` | Reflex and its version |
| `unmapped` | credential, principal, log source, networks, evidence and the next command |

The credential is the derived value Sense works with (a key ID or a hashed token), never a
secret.

## Sigma rules

```bash
reflex export sigma --out sigma/ [--honey honey.yaml]
```

Writes Sigma rules for the detections a single log record shows, so a SIEM can raise them
without Reflex:

| Rule | Log | Level |
|---|---|---|
| AWS quarantined an exposed access key (`RFX-S-007`) | CloudTrail | critical |
| Entra app added a credential to an application (lineage) | Entra audit logs | high |
| GitHub deploy key or webhook created (lineage) | GitHub audit log | medium |
| AWS decoy access key used (`RFX-S-001`, with `--honey`) | CloudTrail | critical |

Every other detector needs a credential's history, a rate or a join between records, which one
Sigma rule can't express. The command lists each with the reason. The Entra rule's field names
are marked to verify: Microsoft documents the Graph shape, and exports differ.

The plan named this `reflex sense export`; it is `reflex export sigma` because `reflex sense`
takes log files as its arguments.

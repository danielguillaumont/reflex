# Shrink

`reflex shrink` (v2.0) reads exported CloudTrail logs and, for each AWS identity, writes what it
used and the IAM policy that would allow exactly that. It is read-only: Reflex prints the
policies and changes nothing. A human reviews each one and applies it.

```bash
reflex shrink logs/*.json --out shrink/
reflex shrink logs/*.json --case cases/RFX-20261211-a1b2 --principal arn:aws:iam::111111111111:user/ci-deployer
```

It writes `shrink.md` (a section per identity) and `shrink.json` (calls, days, actions used and
the policy). With `--case`, a Reach case folder for an IAM user, it also lists what Reach found
granted that the identity never used: the access to take away first.

## How it works

- **Identities:** an IAM user, or the role behind assumed-role sessions (every session of a
  role counts for the role).
- **Calls:** successful calls only. Denied calls are left out, so the policy never grants what
  the identity was already refused. Reflex's own calls are left out.
- **Actions:** a CloudTrail event name is its IAM action, except where AWS's Service
  Authorization Reference names another: `ListBuckets` is `s3:ListAllMyBuckets`,
  `ListObjectsV2` is `s3:ListBucket`, `Converse` is `bedrock:InvokeModel`, and so on. Lambda's
  API version suffix (`UpdateFunctionCode20150331v2`) is dropped. `sts:GetCallerIdentity`
  needs no permission and is left out.
- **The policy:** one `Allow` statement per service, `Resource: "*"`, and an
  `aws:RequestedRegion` condition naming the regions used for regional services. Only the IAM
  policy elements `Version`, `Statement`, `Sid`, `Effect`, `Action`, `Resource` and `Condition`
  appear.

## Before applying a policy

- **Narrow `Resource`.** Shrink doesn't build resource ARNs.
- **Data events.** S3 object calls, Lambda invocations, Bedrock invocations and other data events
  are in the logs only if the trail records them. If it didn't, the policy denies them.
- **`iam:PassRole`** never appears in CloudTrail (IAM Access Analyzer has the same limit). Add
  it by hand if the identity passes roles.
- **Rare work.** The policy covers only the period in the logs. A monthly job or an incident
  tool that didn't run in that period will be denied.
- **Global services.** IAM, STS and other global services get no region condition: the region
  value their requests carry isn't documented clearly (marked to verify), and leaving it out
  can't break a caller.

The same idea as IAM Access Analyzer's policy generation, run offline on exported logs:
[docs/landscape.md](landscape.md).

## In the race

`react-v2-shrunk` races against a world where the leaked key's IAM user was shrunk before the
leak: [results-v2.0.md](results-v2.0.md).

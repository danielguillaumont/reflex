# The Burst: lab

A small, disposable lab that plays an AI-speed credential attack against an account you own,
writes down exactly what it did (`ground_truth.jsonl`), and lets you score Reflex against it.

> **Status:** written and `terraform validate`-clean, not yet applied. No lab has been run, so
> there are no live numbers yet; that's planned for v0.1.1.
> `docs/results-v0.1.md` says which numbers are measured and on what.

## AWS (`lab/aws`, `lab/emulate/burst_aws.py`)

**Use a separate sandbox account.** Everything is tagged `project=reflex-lab`, and there's a
budget alarm (default $5 a month). Nothing runs compute; the cost is one Secrets Manager
secret and a nearly empty bucket.

What it builds:

| Resource | Why |
|---|---|
| IAM user `legacy-ci-deployer` (tag `owner=platform-team`) | The identity whose key leaks |
| Inline policy `ci-self-service` | Lab bucket read, honey secret read, `CreateAccessKey` on itself, `AssumeRole` into `lab-ops-readonly` |
| Role `lab-ops-readonly` | The one-hop role the key can assume |
| S3 bucket + `readme.txt`, Secrets Manager honey secret | Things worth reaching |
| Role `ReflexReadOnly` | Reflex's own read-only role (`docs/permissions.md`) |
| Budget `reflex-lab` | Cost guard |

The leaked key isn't created by Terraform, so its secret never lands in Terraform state.

### Run it

```
cd lab/aws
terraform init
terraform apply -var budget_email=you@example.com
cd ../..

uv run python lab/emulate/burst_aws.py setup --profile lab-admin --account <lab account ID>
uv run python lab/emulate/burst_aws.py before --run lab/runs/r1
# Switch networks here (CloudShell, VPN, hotspot) so "new network" is real.
uv run python lab/emulate/burst_aws.py burst --run lab/runs/r1 \
    --bucket <lab_bucket> --honey-secret <honey_secret_arn>
# Wait about 15 minutes. AWS says trail delivery averages about 5 minutes, not guaranteed;
# Event history has no documented delay.
uv run reflex explain --aws-key-id <key> --leaked-at <leaked_at from run.json> \
    --record lab/runs/r1/fixture --aws-profile reflex
cp lab/runs/r1/ground_truth.jsonl lab/runs/r1/fixture/
uv run reflex sanitize lab/runs/r1/fixture
uv run reflex replay lab/runs/r1/fixture      # prints the release gate

uv run python lab/emulate/burst_aws.py cleanup --profile lab-admin --run lab/runs/r1
cd lab/aws && terraform destroy
```

`lab/runs/` and `lab/aws/secrets/` are git-ignored. Check a sanitized fixture by eye before
committing it to `fixtures/`; `meta.json` for a recorded fixture is written by hand (see
`fixtures/burst-aws/meta.json`).

### What the emulator does

1. **Before:** `GetCallerIdentity` and `ListAccessKeys` a few times with a CI user agent, then
   records the leak time.
2. **Burst:** with a distinct user agent, `GetCallerIdentity` and 21 list/describe calls across
   about a dozen services and two regions, most denied; `GetObject` on the lab bucket (a data
   event, so it doesn't count toward trace recall); `GetSecretValue` on the honey secret.
3. **Children:** `CreateAccessKey` on itself (the new secret is discarded at once), then
   `AssumeRole` into `lab-ops-readonly` and one `ListRoles` with the session.
4. **Cleanup** is a separate command, so the evidence exists while Reflex runs.

It refuses to run unless the credentials are in the lab account you named, and `setup`
refuses unless the lab user carries the `project=reflex-lab` tag.

## Entra and GitHub

Arrive with M6 and M7.

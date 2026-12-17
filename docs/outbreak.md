# Outbreak (v5.0)

An outbreak is many credentials stolen at once: a poisoned GitHub Action or package runs in your
CI and reads every secret its runners can see, then spreads with the tokens it took
([landscape](landscape-v5.md)). `reflex outbreak` works from the IOC and your own exports. It
reads files only and makes no network call.

## Scope: what was exposed

```bash
uv run reflex outbreak scope --ioc ioc.yaml --workflows workflows/ --runs runs/*.json \
  --inventory inventory.yaml --trusts roles.json --lockfiles lockfiles/ --out outbreak/
```

It writes `outbreak/exposure.md` and `outbreak/exposure.json`, and exits 5 when anything was
exposed. Try it on the fake org in `fixtures/outbreak/example/`.

### What it decides

A job is **affected** when a run of it started inside the IOC's window and:

| The job | Grade |
|---|---|
| uses the action at a commit the IOC lists as bad | Confirmed |
| uses it at a tag the IOC lists as moved (`moved_refs`) | Confirmed |
| uses it at another tag or branch, and the IOC says tags were moved | Possible |
| uses it pinned to any other commit | not affected |
| installs packages and its lockfile resolves a bad version | Confirmed |
| installs packages and there is no lockfile | Possible |

A Confirmed job becomes Possible when its workflow was read from today's snapshot rather than
the run's commit, or when the job has an `if:` and may have been skipped.

What an affected job exposes follows GitHub's guidance on compromised runners: unreferenced
secrets are scrubbed, but the `GITHUB_TOKEN` and referenced secrets can be harvested.

| Exposed | Grade |
|---|---|
| A secret the job references (`secrets.X`, `secrets['X']`) | the job's grade |
| Every secret available to it, when it runs `toJSON(secrets)` | the job's grade |
| Every secret available to it, when it calls a reusable workflow with `secrets: inherit` | Possible |
| The job's `GITHUB_TOKEN` (it expires when the job ends: check what it did) | the job's grade |
| An AWS role whose trust accepts the repository's OIDC tokens, with `id-token: write` | Possible |

A secret name resolves as GitHub resolves it: the environment's, then the repository's, then
the organization's (with its visibility). A secret the inventory doesn't list is still reported,
as an unknown credential. An input you didn't give is a gap in the report, never "nothing
exposed".

Not followed: actions inside composite actions, and reusable workflows from other repositories.
Both are listed under "Not followed".

### Inputs

**IOC** (`ioc.yaml`), from the advisory:

```yaml
name: example-org/changed-files compromise
window: {from: 2026-03-14T00:00:00Z, to: 2026-03-16T00:00:00Z}
actions:
  - uses: example-org/changed-files      # owner/repo
    bad: [<40-character commit SHA>, ...]
    moved_refs: [v35]                   # tags known to have pointed at a bad commit
    tags_moved: true                    # any other tag may have
packages:
  - {ecosystem: npm, name: example-colors, versions: ["4.1.1", "4.1.2"]}   # npm or pypi
```

**Workflows** (`--workflows DIR`): `DIR/<owner>/<repo>/<sha>/.github/workflows/*.yml` holds the
files as they were at a run's commit; `DIR/<owner>/<repo>/.github/workflows/` is today's
snapshot, used when the commit's copy isn't there (and the grade drops to Possible).

```bash
# Every workflow file at one commit. TODO(verify): flags against git's current docs.
git -C repo archive <sha> .github/workflows | tar -x -C workflows/<owner>/<repo>/<sha>/
```

**Runs** (`--runs`, repeatable): GitHub's "List workflow runs for a repository" response, as
saved. TODO(verify): the `created` filter's syntax in GitHub's REST docs.

```bash
gh api "repos/<owner>/<repo>/actions/runs?created=2026-03-14..2026-03-16&per_page=100" \
  --paginate > runs/<repo>.json
```

**Inventory** (`--inventory`): what each Actions secret holds. Never a value: a key ID (AWS),
or a fingerprint (`sha256:` and 16 hex digits, as `reflex explain` prints it). Reflex refuses
an inventory that looks like it holds a secret.

```yaml
secrets:
  - {name: AWS_ACCESS_KEY_ID, scope: repo, repo: example-org/api,
     credential: AKIA...EXAMPLE, kind: aws_access_key, label: api deploy key,
     principal: "arn:aws:iam::111111111111:user/api-deploy",   # for outbreak mode
     stored_in: ["aws-secretsmanager:arn:aws:secretsmanager:..."]}
  - {name: NPM_TOKEN, scope: org, visibility: selected, repos: [example-org/api],
     credential: "sha256:...", kind: npm_token}
  - {name: ENTRA_SECRET, scope: environment, repo: example-org/infra, environment: prod,
     credential: "sha256:...", kind: entra_client_secret}
```

`gh secret list --org <org>` and `gh secret list --repo <owner>/<repo>` list names and scopes;
what each holds is yours to fill in.

**Trust policies** (`--trusts`): the `Roles` of `aws iam list-roles`, which include each role's
`AssumeRolePolicyDocument`. TODO(verify): whether the CLI returns the document URL-encoded.

**Lockfiles** (`--lockfiles DIR`): `DIR/<owner>/<repo>/package-lock.json`, `yarn.lock`,
`pnpm-lock.yaml`, `requirements.txt`, `uv.lock`, `poetry.lock` or `Pipfile.lock`, at the
commit that ran.

## Plan: rotate in waves

```bash
uv run reflex outbreak plan --dir outbreak/ --inventory inventory.yaml --reach reach.yaml
```

Rotating a credential while a stolen one that can read it is still alive hands the attacker the
new value: the Trivy compromise went on because rotation was "not atomic" (see the
[landscape](landscape-v5.md)). So the plan orders the exposed credentials by who can read whom:

- a GitHub token that can **write** a repository can read every Actions secret that repository's
  jobs can read, by changing a workflow;
- a credential that can read a **store** (Secrets Manager, SSM Parameter Store) can read every
  credential the inventory says is kept there (`stored_in`).

Waves are the strongly connected components of that graph in reader order. A reader is always in
an earlier wave than what it reads, or in the same one when they read each other; then they're
rotated at the same time, and the plan says so. A credential nothing reads goes in wave 1. Each
credential comes with what to run: Reflex's own `heal` commands where it has them, the vendor's
console otherwise. Job tokens (`GITHUB_TOKEN`) are listed apart: they ended with the job.

**Reach** (`--reach`): what each credential can read. Patterns use `*`. Without it every
credential is in one wave, and the plan says why that is a gap.

```yaml
reach:
  - credential: AKIA...EXAMPLE
    reads: ["aws-secretsmanager:arn:aws:secretsmanager:us-east-1:111111111111:secret:*"]
  - credential: "sha256:..."            # a token that can write two repositories
    write: [example-org/api, example-org/docs]
```

For an AWS key or an Entra secret, `reflex explain` shows what it can reach. For a GitHub token,
the repositories it can push to.

## Mark and status: prove the end

```bash
uv run reflex outbreak mark sha256:... --reason "revoked on npmjs.com" --dir outbreak/
uv run reflex outbreak status --dir outbreak/ --heal heal/ --state state/
```

`status` exits 0 only when every credential in the plan is **proven dead** (a `prove-dead.json`
from `reflex heal verify` with verdict `dead`) or **marked** rotated with a reason, and every
foothold ask React raised for them is done. Otherwise it exits 9 and names the current wave.
A proof that the old value still works (`alive`) keeps it open.

A mark is weaker than a proof, and the output counts them apart. Use one where Reflex can't
retest: an npm or PyPI token, a webhook, a role's sessions. `mark` refuses a credential in a later
wave while an earlier wave is still open (pass `--out-of-order` to say you know), and refuses
anything that looks like a secret.

## Outbreak mode

```bash
uv run reflex outbreak declare outbreak/ --state .reflex --expires 12h --reason "changed-files advisory"
uv run reflex react --apply-due --execute --policy reflex.yaml --state .reflex
uv run reflex outbreak end --state .reflex --reason "every key rotated"
```

In an outbreak the stolen keys are known before anyone uses them. Waiting for each one to set
off an alert, one cap at a time, is what the [v5.0 race](results-v5.0.md) measures as too slow.
Outbreak mode lets React contain them first:

- **A person declares it,** on the command line, with a reason, for at most 48 hours. Nothing
  else can: not an alert, a log or the console. `end` stops it at once.
- **React queues containment for the list,** before any alert: the same Tier 1 actions an
  alert would queue (deactivate an AWS key, disable an Entra app), for every Confirmed
  credential on the declared list that has one, wave by wave. A credential no Tier 1 action
  contains (a GitHub token, an npm token) is left to a person, from the plan. Possible
  credentials are never contained automatically. The inventory's `principal` (an IAM user's
  ARN, an Entra app ID) is what makes the target; without it the action is unresolved and
  refused.
- **Its own budget,** `caps.outbreak` in the policy, per hour. The default, 0, is off: outbreak
  mode then queues but never acts. Only actions on the declared list use it, credential for
  credential; an alert's actions use the normal caps, so a decoy alert can't spend it, and
  outbreak actions don't use up the normal caps either.
- **Every other guard still applies:** the kill switch, `--execute`, `mode: react`, scope, the
  never-list, Tier 1 only, the ratify window (`reflex veto` stops any of them).
- **In the ledger:** the declaration, a digest of what it covers (the exposure list's SHA-256,
  the plan's, every credential, the expiry), and its end. `outbreak.json` in the state folder
  holds the values; recompute the digest to check one against the other.

```yaml
caps: {per_hour: 3, per_day: 10, outbreak: 20}
```

## In Arc

`reflex console outbreak/` shows the outbreak on Arc's seventh view: each credential coloured by
state, the completeness meter `status` is judged by, the waves with their commands to copy, and
when each credential was exposed. To see one simulated:

```bash
uv run reflex race outbreak --seed 111 --contender react-v5 --out outbreak-race
uv run reflex console outbreak-race
```

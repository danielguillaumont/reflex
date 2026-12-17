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

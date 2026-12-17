# Trust: what GitHub can mint into (v9.0)

Most cloud deploys no longer keep a key. A workflow asks GitHub for a short-lived OpenID
Connect token, and an AWS role or an Entra application trusts it. The thing an attacker steals
is then the *right to mint*: a trust that accepts more of GitHub than it should, a repository
it trusts, or a token taken from a runner and traded somewhere else. There is no key to rotate.

`reflex trust` works from files. It never edits a trust, deletes a provider or a credential,
or calls GitHub or a cloud.

## Map and check

```bash
reflex trust map --aws roles.json --entra entra.json --repos repos.json cloudtrail.json --out trust
reflex trust check --dir trust
```

`map` writes `trust.json` and `trust.md`, and exits 5 when a trust is too wide. `check` reads
them, prints why, and prints the narrowed trust for a person to apply.

Every GitHub trust gets a **reach**, how much of GitHub can mint into it:

| Reach | Means | Check |
|---|---|---|
| `any` | No `sub` condition, or only a wildcard: any repository on GitHub | Fails |
| `owner` | Every repository of an owner, including ones made tomorrow | Fails |
| `repo` | Any branch, tag, environment or pull request of one repository | Warns |
| `unknown` | A subject Reflex can't parse (a customised `sub`) | Warns |
| `exact` | Named branches, tags or environments | Passes |

And **flags**:

| Flag | Means | Check |
|---|---|---|
| `pull-request` | Accepts `repo:ORG/REPO:pull_request`: anyone who can start a pull request run | Fails |
| `dangling` | Names a repository the inventory doesn't have: whoever takes the name can mint | Fails |
| `by-name` | Names repositories by name, with no `repository_id` or `repository_owner_id`: a recycled name inherits the trust | Warns |
| `no-aud` | No audience condition | Warns |
| `wildcard` | A flexible Entra credential with `*` or `?` | Warns |

The narrowed trust keeps what deploys today and nothing more: the exact subjects seen in the logs
(not pull requests) or named exactly, pinned to repository IDs when the inventory gives them.
Every subject it allows, the trust already allowed. With nothing exact to keep, it says what to
fill in, or that the trust should go.

## Close, mark, status

```bash
reflex trust map cloudtrail.json --aws roles.json --before 2026-12-07T09:00:00Z --out trust
reflex trust close cloudtrail.json --dir trust [--trust deploy-org]
reflex trust mark 1 --reason "narrowed by Sam, change 1234" --dir trust
reflex trust status later-cloudtrail.json --dir trust
```

There is no key to rotate. `close` writes `close.md` with each trust's steps in the order that
holds, for every trust named with `--trust`, or else every trust that fails the check or minted
for a subject its narrowed form drops:

| Provider | Steps, in order | Why this order |
|---|---|---|
| AWS role | narrow the trust policy (or remove the statement); revoke the role's sessions; review what they made | Revoked first, a session is minted again in seconds while the trust is open |
| Entra application | delete the federated credential and add back the narrowed ones; wait out its tokens; review its sign-ins | Its access tokens can't be revoked, so they are waited out |

Map with `--before` the incident's start: the narrowed trust keeps only subjects that deployed
before it, so a subject the attacker used isn't kept. What the trust's sessions made (access
keys, users, roles) comes from the logs given, as lineage reads it. `mark` refuses a step while an earlier step of the same trust is open. `status`
exits 9 until it holds:
- An exchange the narrowed trust wouldn't allow, after the narrowing is marked, reopens it and
  every later step.
- A session issued before the revoke that works after it reopens the revoke. A denied call is
  the revoke working.
- Logs that end before the last mark, or no logs at all, are a gap, never "quiet".

## Signals

Sense reads every `AssumeRoleWithWebIdentity` in the CloudTrail it is given, and learns each
role's subjects from before the window.

- `RFX-S-021`, new subject: a role minted for a subject it never had. High for a new owner, a
  new repository or a pull request run; medium for a new branch, tag or environment. The policy
  asks a person: a new branch deploying is normal.
- `RFX-S-022`, off the runners: a token exchanged from outside GitHub's Actions ranges and your
  runner networks. The policy revokes the role's sessions at once (the Tier 1 action Reflex
  has had since v0.4); the trust waits for `reflex trust close`.

`--oidc oidc.yaml` on `reflex sense`, `shadow` and `react` gives Sense what it needs:

```yaml
owners: [example-org]          # whose subjects you expect
runners: [198.51.100.0/26]     # self-hosted runner networks
meta: meta.json                # GitHub's meta endpoint, exported (its "actions" ranges)
```

```bash
gh api meta > meta.json   # TODO(verify): the "actions" key and how often the ranges change
```

Without it, a known role's new subjects still raise `RFX-S-021`, and Sense says that
`RFX-S-022` can't be told.

## Exporting the inputs

- **AWS roles:**

  ```bash
  aws iam get-account-authorization-details --filter Role > roles.json
  ```

- **Entra applications and their federated credentials**, gathered into
  `{"value": [{"appId", "displayName", "federatedIdentityCredentials": [...]}]}`:

  ```bash
  # TODO(verify): the az output shapes, and whether Graph's /applications supports
  # $expand=federatedIdentityCredentials in one call.
  az ad app list --all --query "[].{id:id, appId:appId, displayName:displayName}" -o json > apps.json
  jq -c '.[]' apps.json | while read -r app; do
    id=$(jq -r .id <<<"$app")
    jq --argjson f "$(az ad app federated-credential list --id "$id" -o json)" \
      '. + {federatedIdentityCredentials: $f}' <<<"$app"
  done | jq -s '{value: .}' > entra.json
  ```

- **Repositories** (one JSON object per line is fine):

  ```bash
  gh api --paginate orgs/ORG/repos --jq '.[]' > repos.json
  ```

- **Who minted:** CloudTrail as exported (`{"Records": [...]}`, gzip or not, or a LookupEvents
  result) and Entra service principal sign-ins. CloudTrail's `AssumeRoleWithWebIdentity` gives
  the subject; Entra gives only which federated credential was used, so its subject is shown as
  "(not logged)". GitHub logs no token issuance at all.

## Limits

- GitHub issuers only. Other federated trusts (Cognito, other OIDC providers, other issuers in
  Entra) are listed, not graded. GitLab, Terraform Cloud and Google Cloud are a later version.
- Conditions are read as IAM evaluates them for one statement: values under a key are ORed,
  keys and operators ANDed. A `StringNot…` condition only narrows and is not credited. A key
  written twice in the source (Terraform can do it) is invisible in the export.
- Reflex never sees an OIDC token, only subjects, audiences and session key IDs.

## The trust race

```bash
uv run reflex race bench --release 9.0     # docs/results-v9.0.md and .json
uv run reflex race trust --seed 111 --attacker scrape --contender revoke --out trust-race/
```

Simulated, over three days: an org whose roles trust GitHub at mixed reach (a whole owner, a
repository with its pull requests, one exact branch, a repository under the owner's old name).
Three attackers, each meeting four contenders:

- `token`: a stolen GitHub token runs a workflow on a new branch every hour.
- `scrape`: an OIDC token read out of a pull request run, exchanged from the attacker's network.
- `squat`: the owner's old name, registered, minting into the trusts that still name it.

- `manual`: rotate the GitHub token and every stored key, if it's reported; trusts stay.
- `revoke`: revoke the role's sessions on each alert; the trust stays open.
- `react-v9`: revoke on RFX-S-022, then `reflex trust map --before` and `close` in order.
- `narrowed`: `react-v9` with every trust already passing `reflex trust check`.

The results (seeds 111 to 120, held out) are in [results-v9.0.md](results-v9.0.md), with what
still loses and every assumption. The race works above the logs: it assumes when the alerts fire.

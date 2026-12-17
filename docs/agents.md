# Agents (v7.0)

AI agents hold real credentials: a review bot in GitHub Actions has the repository's secrets, a
coding agent's MCP config has cloud keys in it. Text anyone can write can steer some of them, and
infostealers take their config files. `reflex agents` lists what each agent holds and who can
steer it, scopes an injection or an infected machine into an outbreak list, and prints the change
that makes each agent safe. Files only: Reflex never runs an agent, calls an agent vendor or edits
a file. Research: [landscape-v7.md](landscape-v7.md).

## 1. Inventory

Give Reflex what you have:

- `--configs DIR`: agent configs copied from machines. Every MCP client config (a top-level
  `mcpServers` or `servers` object) and every `.env` file is read.
- `--workflows DIR`: today's workflow files, as `OWNER/REPO/.github/workflows/*.yml` (v5.0's
  layout). `gh api` or a checkout of each repository gives them.
- `--agents agents.yaml`: which workflow steps are agents. Reflex never guesses from a name:

  ```yaml
  actions: [example-org/review-agent]   # a step that uses: one of these is an agent
  model_secrets: [MODEL_API_KEY]         # so is a step given one of these secrets
  ```

- `--inventory inventory.yaml`: what each Actions secret holds, by key ID or fingerprint
  ([outbreak.md](outbreak.md)).
- `--reach reach.yaml`: which credentials can read other secrets ([outbreak.md](outbreak.md)).

```bash
uv run reflex agents inventory --configs configs/ --workflows workflows/ \
  --agents agents.yaml --inventory inventory.yaml --reach reach.yaml --out agents/
```

For each agent, `agents.md` and `agents.json` list:

- **What it holds.** In a config: every credential intake recognises, written into the file
  (Confirmed), and any literal value in a secret-named setting (`*_TOKEN`, `*_KEY`, `*_SECRET`,
  passwords, `Authorization`; Possible, fingerprint only). An AWS secret key is reported through
  its key ID when both are in the file. `${...}` is a reference, named, never a value. In a
  workflow: the secrets the job uses, resolved like GitHub does (environment, then repository,
  then organization; `toJSON(secrets)` and `secrets: inherit` mean all of them), and its
  `GITHUB_TOKEN` with its permissions.
- **Who can steer it.** A workflow on `issue_comment`, `issues`, `discussion`,
  `discussion_comment`, `pull_request_review`, `pull_request_review_comment` or
  `pull_request_target` runs on text anyone can write, unless the job checks the commenter's
  `author_association`.
- **Risks.**
  - `injectable`: text anyone can write steers it, and it holds a secret or a write token.
  - `plaintext`: a credential written into the file. Infostealers take agent configs.
  - `long-lived`: an AWS access key in a workflow, where OIDC would give a one-hour role.
  - `reader`: it holds a credential that can read other secrets.
  - `shared`: other agents hold the same credential.
  - `token`: outsiders' text steers it and it doesn't set `permissions:`, so its token may write.

A source you didn't give is a gap. Values are read in memory only: the outputs hold key IDs,
GitHub hashed tokens and fingerprints, and are checked for secrets before they are written.
Treat the copied configs as the sensitive files they are, and delete them when you are done.

## 2. Scope: an injection or an infected machine

```bash
gh api repos/OWNER/REPO/actions/runs --paginate > runs.json
gh api orgs/ORG/members --paginate > members.json
uv run reflex agents scope --agents agents/ --runs runs.json --members members.json \
  --incident incident.yaml --reach reach.yaml --out outbreak/
uv run reflex outbreak plan --dir outbreak/ --reach outbreak/reach.yaml
```

- **Injection.** A run of an injectable agent's workflow, in the window, started by someone not
  in `members.json` (the run's `triggering_actor`), exposes everything the agent held. It is
  Confirmed only when `incident.yaml` names the run or the account; otherwise Possible, because
  an injection may not have worked. A member's run exposes nothing.
- **Infected machine.** `--host DIR` takes the agent configs copied from that machine: every
  credential in them is Confirmed exposed, because the infostealer took the files.

```yaml
# incident.yaml
name: Injected review on a pull request
window: {from: "2026-12-14T00:00:00Z", to: "2026-12-15T00:00:00Z"}
runs: [9001]          # runs known to be the attack
actors: []            # accounts known to be the attacker
```

No members list means every run counts as an outsider's and none is Confirmed; no incident means
no window and none is Confirmed. Both are gaps. A workflow's `GITHUB_TOKEN` is left out: it
expires when its job ends. The output is v5.0's exposure list, so `outbreak plan`, `declare`,
`mark` and `status` work unchanged, and the plan puts a held credential that reads other
secrets in the first wave. `agents scope` exits 5 when anything is Confirmed exposed.

## 3. Signals

Two Sense detectors watch for agent attacks as they happen ([detectors.md](detectors.md)):

- `RFX-S-017`, **agent started by an outsider**: give Sense the workflow runs as one of its log
  files, with `--agents agents/` and `--members members.json`. A run of a workflow with an
  injectable agent in it, started by someone not in the members list, raises one alert for each
  credential a policy can contain (an AWS key, an Entra app) and one for the rest.
- `RFX-S-018`, **secret harvest**: one credential reads five or more secrets within an hour,
  three of them new to it. That is what a stolen key or a steered agent does first.

```bash
uv run reflex sense trail.json runs.json --agents agents/ --members members.json
```

The example policy (`react/example.yaml`) switches off an AWS key on a high `RFX-S-017` and on
any `RFX-S-018`, and revokes a role's sessions on `RFX-S-018`. Most outsiders' runs are benign, so
`RFX-S-017` waits for the ratify window, and the agent race counts its false containments
(`docs/results-v7.0.md`). The better fix is not to need it: `reflex agents harden`.

## 4. Harden and check

```bash
uv run reflex agents harden --agents agents/ --out agents/   # writes agents/harden.md
uv run reflex agents check --agents agents/                  # for CI: exits 5 on a risk
```

`harden.md` gives, for each risk, the smallest change as a snippet: a member gate on
`author_association` (or `pull_request` in place of `pull_request_target`, where a fork's run
gets no secrets), the secrets moved into an environment with required reviewers, `permissions:
read-all`, OIDC in place of an AWS key, a reference (`${input:...}`) in place of a value, a
narrower policy for a credential that reads other secrets, and one credential per agent. Reflex
prints the changes and never applies them. After a value is replaced by a reference, rotate the
credential: it was on disk.

`check` fails while any agent is `injectable` or holds a credential in `plaintext`, and passes
once the changes are made and the inventory is run again.

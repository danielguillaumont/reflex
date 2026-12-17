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

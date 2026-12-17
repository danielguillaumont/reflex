# Landscape for v7.0: the credentials AI agents hold

Research behind BUILD_PLAN section 27, December 2026. Most sources are security research notes
and news coverage; where a primary write-up wasn't checked, that is said.

## What changed in 2026

**Agents became the way in.** AI agents now hold real credentials: a review bot in GitHub
Actions has the repository's secrets in its environment; a coding agent on a laptop has cloud
keys in its MCP server config. Three kinds of incident kept recurring.

1. **Prompt injection makes an agent leak its own secrets.** In April 2026 researchers showed that
   text in a pull request title, issue body or comment could make three vendors' coding agents
   running in GitHub Actions reveal their workflow secrets, including the model API key and
   `GITHUB_TOKEN`, back through GitHub itself; opening a PR was enough to trigger the agent
   ([CSA, "Comment and Control"](https://labs.cloudsecurityalliance.org/research/csa-research-note-comment-control-github-prompt-injection-20/),
   [VentureBeat](https://venturebeat.com/security/ai-agent-runtime-security-system-card-audit-comment-and-control-2026)).
   Microsoft found a path where injected text let an agent read the process environment and
   the model key in it ([Microsoft Security, June 2026](https://www.microsoft.com/en-us/security/blog/?p=147931)).
   Follow-on flaws were reported in August, so fixes did not close the class
   ([CSA, August 2026](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-coding-agent-ci-prompt-injection-202608/)).
   An issue-title injection against an open-source project's triage bot was exploited in the
   wild a week after disclosure and, with cache poisoning, led to a malicious release
   ([CSA, May 2026](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-github-actions-security-20260503-csa-st/)).
2. **Infostealers take agent config files.** Wiz describes infostealers as the main way into
   cloud, code and AI environments, taking cloud CLI credential files, GitHub CLI config and AI
   keys ([Wiz, "The Infostealer Incursion"](https://www.wiz.io/blog/infostealer-incursion-cloud-ai-credentials)).
   A 2026 stealer searches specifically for AI agents' config files
   ([Dark Reading on Djinn](https://www.darkreading.com/cyberattacks-data-breaches/djinn-stealer-targets-cloud-ai-credentials),
   [Gen Digital](https://www.gendigital.com/blog/insights/research/infostealers-your-ai-agent)).
   Stolen sessions and tokens bypass MFA; revocation, not a password reset, ends them
   ([CSA, September 2026](https://labs.cloudsecurityalliance.org/research/csa-research-note-infostealer-ai-token-replay-20260911-csa-s/)).
   Earlier, the Nx package compromise ran developers' own AI CLIs with permission checks off to
   search their disks for secrets, and published them through the victims' GitHub accounts
   ([Wiz on s1ngularity](https://wiz.io/blog/s1ngularity-supply-chain-attack),
   [Okta](https://www.okta.com/blog/threat-intelligence/the-s1ngularity-attack--when-attackers-prompt-your-ai-agents-to/)).
3. **MCP servers became a target.** A repository's MCP config was auto-loaded by an IDE
   extension and ran commands with the developer's AWS credentials
   ([Wiz on the Amazon Q extension](https://wiz.io/blog/amazon-q-vulnerability)). An MCP server
   bug chained with other flaws let an attacker take 329 customers' AI provider keys from a
   SaaS product ([Phoenix Security on PostHog](https://phoenix.security/posthog-mcp-breach-psa-2026-00003-ai-key-theft/);
   secondary source).

**Attackers now move at machine speed.** AWS reported that a probable autonomous agent, reading
a decoy MCP server's tool list, took decoy cloud credentials within 348 milliseconds, tested
them within 10 seconds, and ran a 94-step intrusion in 12.7 minutes; attempts on AI software
rose about 800% from Q1 to Q3 2026 ([Amazon, December 2026](https://www.aboutamazon.com/news/aws/aws-madpot-ai-threat-intelligence),
[The Register](https://www.theregister.com/a/5314115)). Any response that waits for a key's
first use, then for logs, then for a ratify window, loses the first minutes every time.

## What defenders are told to do

- Assume injection succeeds whenever an attacker controls the input. Give agents read-only
  permissions, keep secrets out of workflows that run on outsiders' text, don't pass raw issue,
  PR or commit text into prompts, and avoid `pull_request_target` in public repositories
  ([Aikido checklist](https://www.aikido.dev/blog/checklist-github-actions),
  [Wiz on AI-powered Actions](https://wiz.io/blog/github-actions-security-ai-powered-actions-vulnerabilities),
  [OWASP GitHub Actions cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.html)).
- `issue_comment`, `issues`, `pull_request_review`, `pull_request_review_comment` and
  `pull_request_target` all run with secret access (Aikido).
- On an infected host, rotate every cloud and AI key the agent configs held and invalidate the
  local credential files (Wiz).

## Formats Reflex reads

- MCP client configs: a top-level `mcpServers` object (portable `.mcp.json`) or `servers`
  (`.vscode/mcp.json`); each server has `command`, `args`, `env`, `envFile`, or `url` and
  `headers`; values may be references such as `${env:NAME}` or `${input:id}`
  ([VS Code MCP configuration reference](https://code.visualstudio.com/docs/copilot/reference/mcp-configuration)).
  Other clients' reference syntax differs; Reflex treats any `${...}` as a reference, not a
  value. `TODO(verify)` against each client's docs.
- Workflow runs from GitHub's REST API (`event`, `path`, `triggering_actor`, `created_at`),
  as v5.0 already reads. The audit log records workflow run creation too, but that event is
  API-only and Enterprise-only ([GitHub changelog](https://github.blog/changelog/2021-02-23-github-actions-workflow-run-events-are-now-included-in-the-audit-log/));
  Reflex reads the runs export.

## What v7.0 takes, and what it leaves

Taken:
- An inventory of what each agent holds and how it can be reached: MCP configs, agent `.env`
  files, and agent steps in workflows, with the injectable ones (outsiders' text in, secrets in
  reach) called out.
- Scope after an injection or an infected host, in v5.0's exposure format, so the outbreak plan,
  mode and proof work unchanged.
- Signals: an injectable agent run started by an outsider, and a credential harvesting secret
  values from a store (what the MadPot agent and the worms did next).
- Hardening steps per agent, and a check that fails a pipeline while an injectable agent holds a
  secret: prevention beats response at machine speed.
- A race that measures it, losses and false alarms included.

Left: running or sandboxing agents, scanning prompts or model output, any agent vendor's API,
reading mail or chat, and any new cloud operation.

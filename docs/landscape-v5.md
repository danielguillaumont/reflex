# Landscape for v5.0: when credentials are stolen by the thousand

Research for v5.0 (BUILD_PLAN section 25), done 2026-12-16 from public pages. Vendor claims are
as their authors state them; numbers differ between sources and are quoted as given. Nothing
here was run.

## What changed: outbreaks, not single leaks

Reflex v0.1 to v4.0 answer "one key leaked". The attacks of 2025 and 2026 steal many at once,
from the places credentials meet: CI runners, package registries and SaaS integrations.

- **Shai-Hulud** (npm worm, from September 2025). It found tokens with TruffleHog, injected a
  script into packages and republished them; its second wave published around 400,000 raw
  secrets to about 30,000 GitHub repositories
  ([BleepingComputer](https://www.bleepingcomputer.com/news/security/shai-hulud-20-npm-malware-attack-exposed-up-to-400-000-dev-secrets/),
  [GitGuardian](https://blog.gitguardian.com/shai-hulud-2/),
  [Check Point](https://blog.checkpoint.com/research/shai-hulud-2-0-inside-the-second-coming-the-most-aggressive-npm-supply-chain-attack-of-2025/)).
  It used stolen GitHub tokens to spread and to create public repositories holding what it
  stole; GitGuardian counted 971 such repositories in one analysis
  ([GitGuardian](https://blog.gitguardian.com/shai-hulud-a-persistent-secret-leaking-campaign/)).
- **Mini Shai-Hulud** (May 2026) hit the TanStack dependency tree. No npm token was stolen: the
  worm read tokens from the GitHub Actions runner's memory and exchanged them for publish
  credentials ([Akamai](https://www.akamai.com/blog/security-research/mini-shai-hulud-worm-returns-goes-public),
  [Semgrep](https://semgrep.dev/blog/2026/children-of-shai-hulud-an-analysis-of-the-the-evolution-delivery-and-spread-of-the-tanstack-shai-hulud-campaign)).
  Its source code was then published for others to adapt.
- **TeamPCP** (March 2026) moved from one compromised open-source project's CI to the next. One
  report gives 78,330 secrets from 2,186 organisations in five days
  ([StepSecurity, citing CloudSEK](https://www.stepsecurity.io/blog/teampcp-supply-chain-attack-cicd-secrets-cloudsek-disclosure)).
- **Trivy** (Aqua Security, February to March 2026). A token stolen through a
  `pull_request_target` workflow led to a compromise on March 1. Aqua rotated credentials, but
  the rotation "was not atomic"; the attacker kept access through credentials still valid and
  struck again on March 19, force-pushing 75 or 76 of the action's version tags (sources differ)
  ([advisory GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23),
  [Aqua](https://www.aquasec.com/blog/trivy-supply-chain-attack/),
  [Docker](https://www.docker.com/blog/trivy-supply-chain-compromise-what-docker-hub-users-should-know/),
  [Snyk](https://snyk.io/articles/trivy-github-actions-supply-chain-compromise/)). Tenable notes
  that a valid token could read the newly rotated secrets during the days the rotation took
  ([Tenable](https://www.tenable.com/cve/CVE-2026-33634)).
- **tj-actions/changed-files** (March 2025): a compromised action printed CI secrets into
  workflow logs ([InfoWorld](https://www.infoworld.com/article/3849245/github-suffers-a-cascading-supply-chain-attack-compromising-ci-cd-secrets.html)).
- **Salesloft Drift** (August 2025): stolen OAuth tokens for one integration were used to take
  data from many companies' Salesforce instances. Revoking in one system didn't revoke in the
  others the integration bridged, and stale grants stayed open
  ([Google Threat Intelligence](https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift),
  [SC World](https://www.scworld.com/perspective/four-lessons-from-the-salesloft-oauth-hack),
  [Varonis](https://www.varonis.com/blog/salesloft-drift-breach-and-saas-risk)).
- **Scale.** GitGuardian counted about 28.65 million new hardcoded secrets in public GitHub
  commits in 2025, and leaked AI-service secrets up 81%
  ([State of Secrets Sprawl 2026](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/)).

## What a CI compromise exposes

GitHub's guidance on compromised runners: Actions scrubs secrets that a workflow doesn't
reference, but "the GITHUB_TOKEN and any referenced secrets can be harvested by a determined
attacker" ([GitHub docs](https://docs.github.com/en/enterprise-server@3.19/actions/concepts/security/compromised-runners)).
The tj-actions and trivy-action payloads read the `Runner.Worker` process's memory
([StepSecurity runbook](https://docs.stepsecurity.io/github-actions/harden-runner/runbooks/triaging-runner.worker-memory-read)).
Responders advise treating every credential reachable from an affected runner as stolen, and
using the audit logs to rebuild the exposure window
([CloudSEK](https://www.cloudsek.com/knowledge-base/ci-cd-credential-exposure)); and warn that a
stolen identity can outlive a rotation through what it added, such as federated credentials.

## What responders lack

- Scoping by hand: which workflows ran the bad version, in which window, with which secrets.
  Vendor tools detect (StepSecurity, Socket, GitGuardian); none we found turns an IOC into the
  list of credentials to rotate, graded, from the operator's own exports.
- An order for rotation. A credential that can read others (a GitHub token that can push a
  workflow, an AWS key that can read Secrets Manager) re-steals every new value until it is
  rotated itself. Trivy's second wave is that failure.
- A test for "done". Rotation is reported as a task list; nothing proves every exposed
  credential dead.
- Caps built for one incident. Reflex v3.0's caps (6 an hour) protect against a flood of decoys;
  an outbreak of 40 real credentials waits behind them for most of a day.

## What v5.0 takes, and what it leaves

- **Taken:** scoping from the IOC and the operator's exports (workflows, runs, a secret
  inventory, OIDC trust policies), graded as GitHub's guidance implies: referenced secrets and
  the job's token Confirmed, inherited secrets and OIDC roles Possible. Rotation in waves from a
  "who can read whom" graph, cycles rotated together. Completeness proven, not ticked. A
  human-declared, expiring outbreak mode with its own budget. npm and PyPI tokens as kinds
  (prefixes `npm_` per [GitHub](https://github.blog/changelog/2021-09-23-npm-has-a-new-access-token-format)
  and `pypi-` per [PyPI](https://warehouse.pypa.io/development/token-scanning.html)). A
  detector for a credential spreading across repositories.
- **Left:** fetching IOCs or workflows from the network (the operator supplies them), reading
  runner memory or Actions logs, revoking GitHub, npm or PyPI tokens through an API (asks, as
  before), scanning packages, OAuth grants in SaaS apps (no log source Reflex reads yet), and any
  new cloud operation.

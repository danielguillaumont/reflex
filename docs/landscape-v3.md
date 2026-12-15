# Landscape for v3.0: who attacks a responder, and how

Research for v3.0 (BUILD_PLAN section 23), done 2026-12-14 from public pages, plus a red team
of Reflex v2.0.0's own code. Vendor and research claims are as their authors state them;
nothing here was run. Items marked *unverified* were seen only in secondary reporting.

v3.0 starts from one assumption: **the attacker knows Reflex.** It is open source, its rules
are public, and its user agent, role names and example policy are in this repository. A
serious adversary (a state service or an organised crew) reads them before it acts.

## Red team of Reflex v2.0.0

Read from the code, then tested where it could be.

| # | Weakness | How an attacker uses it | Tested |
|---|---|---|---|
| 1 | **Camouflage.** A log event whose user agent contains `reflex/` is treated as Reflex's own call and never examined | Add ` reflex/2.0.0` to the attack tool's user agent. Every detector goes quiet | Yes: the burst fixture raises `RFX-S-003`; the same records with the suffix raise nothing |
| 2 | **Framing.** Any CloudTrail record attaching `AWSCompromisedKeyQuarantine*` counts as AWS's exposure report, whoever made it, and covers all of that user's keys. The example policy acts on it at once | Anyone allowed `iam:AttachUserPolicy`, or able to write to the log bucket, gets Reflex to switch off a production user's keys | From the code |
| 3 | **Cap exhaustion.** The hourly and daily caps are first come, first served | Trip alerts on cheap credentials first; the real containment waits behind them | From the code |
| 4 | **Ledger rewrite.** The ledger is a SHA-256 chain with no key | Whoever can write `.reflex/` can rewrite the whole chain so it still verifies | From the code |
| 5 | **Baseline poisoning.** Every event before the window is learned as normal | A sleeper uses the key quietly for days; its network becomes known | From the code |
| 6 | **Output injection.** Attacker-chosen user agent text reaches the rotation playbook, a page humans copy commands from, as raw Markdown | Plant a link or an instruction in the playbook, or in text an AI agent reads | From the code |
| 7 | **Blinding.** No detector for turning logging off or down | `StopLogging`, or quieter: `PutEventSelectors`, a lifecycle rule on the log bucket | Gap |
| 8 | **Forged or missing logs.** Log files are trusted as given | Delete or edit records in the log bucket | Gap |
| 9 | **Release supply chain.** Tags are unsigned; releases carry no built artifact or provenance | A hijacked tag or release, as happened to other security tools' Actions | Gap |

## How capable adversaries work against cloud identities

- **Blinding.** Scattered Spider deletes CloudTrail selectively ([CISA AA23-320A, updated
  2025-07-29](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a)). Turning a
  trail down without stopping it, through event selectors, a lifecycle rule or a bucket policy,
  is documented as a technique ([Stratus Red Team](https://stratus-red-team.cloud/attack-techniques/AWS/aws.defense-evasion.cloudtrail-event-selectors/)).
  GuardDuty trusted-IP lists and suppression filters do the same for detection
  ([Hacking the Cloud](https://hackingthe.cloud/aws/avoiding-detection/modify-guardduty-config/)).
  LLMjacking crews check `GetModelInvocationLoggingConfiguration` before invoking models
  ([Sysdig](https://www.sysdig.com/blog/growing-dangers-of-llmjacking)).
- **Looking local.** Midnight Blizzard sprays through residential proxies; Volt Typhoon routes
  through home routers near the victim ([Microsoft, 2024](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/),
  [CISA AA24-038A](https://cisa.gov/news-events/cybersecurity-advisories/aa24-038a)). A network
  that looks normal is weak evidence.
- **Watching the defenders.** Scattered Spider joins incident calls and reads the victim's
  chat (AA23-320A). Assume the attacker reads Reflex's alerts.
- **Persistence that outlives the key.** Storm-0501 added a federated domain to Entra
  ([Microsoft, 2025-08-27](https://www.microsoft.com/security/blog/2025/08/27/storm-0501s-evolving-techniques-lead-to-cloud-based-ransomware/));
  Midnight Blizzard added credentials to an existing service principal and granted app roles
  ([Wiz](https://www.wiz.io/blog/midnight-blizzard-microsoft-breach-analysis-and-best-practices));
  LUCR-3 added identity providers and IAM users with blending names
  ([Permiso](https://permiso.io/blog/lucr-3-scattered-spider-getting-saas-y-in-the-cloud)).
  Exposed AWS keys get a new IAM user within minutes ([Unit 42](https://unit42.paloaltonetworks.com/detecting-exposed-aws-iam-credentials/)).
  Termination protection slows cleanup ([AWS, 2025-11](https://aws.amazon.com/blogs/security/cryptomining-campaign-targeting-amazon-ec2-and-amazon-ecs/)).
- **Burn and rotate.** Agentic intrusions create and delete short-lived service accounts in a
  loop, and one leaked credential was used from many addresses with one user agent
  ([Google GTIG, 2026-11-16](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)).
- **Attacking security tools.** tj-actions and reviewdog (March 2025), and Trivy and KICS
  (March 2026), had their Action tags moved to malicious code
  ([CISA](https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-github-action-cve-2025-30066),
  [Wiz](https://www.wiz.io/blog/teampcp-attack-kics-github-action)). Silk Typhoon used a
  security vendor's own API key ([Microsoft, 2025-03-05](https://www.microsoft.com/en-us/security/blog/2025/03/05/silk-typhoon-targeting-it-supply-chain/)).
  A responder's identity is a target, and its release is a supply chain.

Forged leak reports, alert flooding and baseline poisoning against a responder have no
documented case in the wild that we found. They are design threats, and v3.0 treats them so.

## What AI labs and their threat teams published

- **Agentic attackers.** Google's threat teams describe offensive agent frameworks in bursts of
  2 to 25 seconds with long pauses, `DryRun` probes, and compromise to deep access in 15
  minutes to 4 hours ([GTIG, 2026-10-30](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)).
  Anthropic reports one stolen developer token reaching cloud admin in about 3 hours, and
  stolen AI API keys resold and rotated through proxies ([Anthropic, September 2026](https://www.anthropic.com/threat-intelligence-report-september-2026)).
- **LLMjacking beyond Bedrock.** Google lists the discovery, enablement and logging-off calls on
  AWS, Azure and GCP ([GTIG, 2026-11-02](https://cloud.google.com/blog/topics/threat-intelligence/llmjacking-monetizing-compromised-cloud-models)).
  Datadog finds Gemini and Azure Foundry keys mostly long-lived
  ([Datadog, 2026](https://www.datadoghq.com/blog/cloud-security-study-learnings-2026)) *unverified*.
- **Prompt injection through logs.** Attacker-controlled user agent and URL fields steered LLM
  summaries of security logs most of the time ([arXiv 2605.24421](https://arxiv.org/html/2605.24421v1))
  *unverified*. Tools that hand logs to AI agents must keep attacker text labelled and out of prose.
- **Agents as identities.** Microsoft (Entra Agent ID), AWS (agent identity, Credential Broker)
  and Okta (Cross App Access) are making agents first-class identities, mostly in preview
  *unverified*. Meta's "Rule of Two" says an agent should not combine untrusted input,
  sensitive data and the power to change state ([Meta](https://ai.meta.com/blog/practical-ai-agent-security/)).
- **Defence moves to the first 15 minutes.** Google's CISO advises rehearsing the first 15
  minutes, disabling rather than deleting, and sweeping for persistence that isn't a key
  ([Google Cloud, 2026-12-11](https://cloud.google.com/blog/products/identity-security/practical-steps-to-harden-your-cloud-against-machine-speed-account-takeover)).

## Tools and services

| Project or service | What it does | Taken | Left |
|---|---|---|---|
| CloudTrail log file integrity (digest files) | Hourly digests list each log file's SHA-256 and chain to the previous digest; digests are signed | **Log integrity:** check exported logs against their digests; a missing or altered file is a gap or an alert | The RSA signature check: the signature is in S3 object metadata, not the file (to verify) |
| GitHub artifact attestations, SLSA | Signed build provenance for release files | **Release hardening:** the release workflow builds the wheel and sdist and attests them | Publishing to PyPI: a public step the owner decides |
| GitGuardian NHI incidents (2026-12-02) | One incident per credential, all its locations; "redeploy consumers before revoking" | Already Heal's order (v0.5); nothing new | |
| GitHub Credential Revocation API | Revokes tokens without owning them | Named in the GitHub playbook as a human step | Calling it: not reversible |
| `AWSCompromisedKeyQuarantineV4` (*unverified*) | A newer version of AWS's quarantine policy | Matched by prefix (already) and tested | |
| Stratus Red Team, Grimoire | Detonate techniques; capture their CloudTrail | Each new race adversary is labelled with the closest technique | Real detonation: no lab |
| Senrigan, Invictus, chainsaw (offline hunting) | Hunt lists over exported logs | The blinding and foothold action lists were checked against public hunt lists | A query engine |
| MCP servers for security data (KamoTrace) | Let an AI agent read logs | **`reflex mcp`**: read-only, stdio, attacker text labelled | Exposing containment to an agent |
| AI-decided response | An LLM decides | | As v2.0: decisions stay rule-based |

# Landscape for v6.0: when the vendor is breached

Research for v6.0 (BUILD_PLAN section 26), done 2026-12-17 from public pages. Vendor claims are
as their authors state them; numbers and dates differ between sources and are quoted as given.
Nothing here was run.

## What changed: the key wasn't yours

Reflex v0.1 to v5.0 start from a credential of yours that leaked or was stolen. The largest data
thefts of 2025 and 2026 started somewhere else: at a vendor you had connected to your systems.
The attacker took the vendor's OAuth tokens and used them as the vendor.

- **Salesloft Drift** (August 2025). Google Threat Intelligence describes UNC6395 using stolen
  OAuth tokens for the Drift app to export large volumes of data from many companies' Salesforce
  instances, querying objects such as Account, Case, User and Opportunity. The actor deleted its
  query jobs; Google says logs were not affected. It searched what it took for AWS access keys
  (`AKIA`), passwords and Snowflake-related tokens. Activity ran from as early as August 8 to at
  least August 18, 2025; Salesloft revoked all Drift tokens on August 20. A Drift Email token was
  also used against a small number of Google Workspace accounts. The IOCs include user agents
  such as `Salesforce-Multi-Org-Fetcher/1.0` and `python-requests/2.32.4`, two hosting IPs and
  Tor exit nodes
  ([Google Threat Intelligence](https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift)).
- **Gainsight** (November 2025). Salesforce revoked all access and refresh tokens for
  Gainsight-published apps and removed them from the AppExchange
  ([Help Net Security](https://www.helpnetsecurity.com/2025/11/20/salesforce-investigates-new-incident-echoing-salesloft-drift-compromise/),
  [CSO](https://www.csoonline.com/article/4094506/oauth-token-compromise-hits-salesforce-ecosystem-again-gainsight-impacted.html)).
  Google said more than 200 instances may have been affected
  ([Oasis](https://www.oasis.security/blog/gainsight-salesforce-oauth-incident)). One analysis
  links the Gainsight tokens to secrets stolen in the Drift incident
  ([Astrix](https://astrix.security/learn/blog/salesforce-advisor-gainsight-breach/)): one
  vendor's breach fed the next.
- **Klue** (June 2026). The Cloud Security Alliance's note on a year of these breaches reports
  Salesforce disabling the Klue integration after token abuse, and advises treating every token
  of an affected integration that was active in the window as compromised
  ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-shinyhunters-oauth-saas-abuse-20260716-csa/)).
  Some secondary sources date these incidents differently; v6.0 uses Google's dates for Drift.

## What responders had to do by hand

- **Find the grants.** Every company had to work out which of its systems the vendor was
  connected to, under which app names, with which permissions. Vendors publish several apps.
- **Revoke in the right place.** Revoking at the vendor doesn't revoke in Salesforce or Microsoft
  365. One guide notes a Salesforce refresh token policy of "valid until revoked" is not checked
  until the token is next used, so changing it doesn't end access already granted
  ([NHI Mgmt Group](https://nhimg.org/saas-integration-token-breach-response-guide)).
- **Read the logs.** Google names Salesforce Event Monitoring, the Drift connected app's
  authentication activity and UniqueQuery events. The same guide reports roughly 250 Gainsight
  tokens bulk-tested before use: many tokens first used from new infrastructure is a signal.
- **Search what was taken for secrets.** Google recommends searching for `AKIA`, Snowflake,
  `password`, `secret`, `key` and login URLs, and running TruffleHog. Support cases were a prime
  target because staff paste credentials into them
  ([Mind Core](https://mind-core.com/blogs/oauth-token-theft-hit-700-firms-through-one-saas-vendor)).
- **Name an owner** who can revoke every token of an integration within the hour
  ([Wasteland](https://wasteland.me/intel/salesloft-drift-oauth-supply-chain-mass-data-theft)).

## Faster attackers

- In a decoy study summarised by the Cloud Security Alliance, fake AWS and AI keys planted in
  container images were used quickly after exposure
  ([CSA Frontier Ready Daily](https://labs.cloudsecurityalliance.org/research/frontier-ready-daily-20261126/)).
- Unit 42 describes an intrusion where a human left execution to AI agents, cutting a two-week
  attack to about ten hours and taking cloud access keys
  ([Dark Reading](https://www.darkreading.com/cyberattacks-data-breaches/ai-machine-speed-2-week-attack-10-hours)).
  MOXFIVE reports machine-speed behaviour in more than six in ten of its cases by Q3 2026
  ([MOXFIVE](https://www.moxfive.com/blog/inside-the-breaches-ai-is-already-shaping)).
- For v6.0 this means a key found in loot may be used within minutes. The race models that, and
  publishes the keys used before Reflex could act.

## AI agents are integrations too

AI assistants and agents reach company data through the same OAuth grants and connector tokens,
and their secrets leak into configuration files: GitGuardian counts tens of thousands of secrets
in public MCP configuration files
([GitGuardian](https://blog.gitguardian.com/nhi-security-in-the-age-of-ai/)). v6.0 treats an
agent's grant like any vendor's: it is in the inventory with its reach.

## What v6.0 takes and leaves

| Taken | Why |
|---|---|
| A grant inventory from exports, with a reach class | The first question in every one of these incidents |
| Matching an advisory to grants, by app ID (Confirmed) or publisher (Possible) | Vendors publish several apps; Gainsight's were revoked as a set |
| Salesforce event log reading, bulk-pull and sweep detectors | The signals Google and the guides name |
| Scanning exported records for credentials, keeping derived values only | What the attacker did with the data, done first by the defender |
| Handing everything to v5.0's outbreak list | Waves, outbreak mode and proof already exist |

| Left | Why |
|---|---|
| Calling SaaS APIs, revoking tokens | Reflex stays read-only except v0.4's Tier 1; no account to test against |
| Real-time Salesforce event streaming | Needs a live org; exported logs first |
| Reading mail or file contents, data loss prevention | Out of scope; record text is never kept |
| SaaS posture scoring | Other tools do it; v6.0 lists two standing risks only |

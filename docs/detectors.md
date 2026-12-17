# Sense detectors

`reflex sense` reads exported logs and makes no cloud calls. It learns what each credential
normally does from the events before the window, which defaults to the last 24 hours before the
newest event, or `--since`. It then runs these detectors over the window. Each detector is a
pure function in `src/reflex_responder/sense/detectors.py`.

| ID | Name | Fires when | Severity | Fires at |
|---|---|---|---|---|
| `RFX-S-001` | Decoy credential used | Any call by a credential in `--honey honey.yaml` | critical | the first call |
| `RFX-S-002` | Leaked credential used | A credential in a `--leaks` report (gitleaks JSON or TruffleHog JSON lines) is used at or after the finding's commit time. Any use counts when the report has no date. | critical | the first use after the leak |
| `RFX-S-003` | Machine-speed burst from a new place | At least 5 calls, each at most 5 s after the last, from one network, where the network or the user agent was never seen for this credential. A session's issuing network and its parent key's networks count as seen. A session whose issuing record isn't in the logs yet (CloudTrail delivers records minutes apart, not in order) is judged by its role's earlier sessions (v1.0). A credential already seen on 5 or more networks roams, so for it a new network counts only with a new user agent, a new service or recon. | high if it also uses a service the credential never used, or has at least 3 and a quarter of its calls denied; otherwise medium | the 5th call |
| `RFX-S-004` | Session used from elsewhere | An AWS temporary key (`ASIA…`) is used from an IP other than the one its issuing STS call came from | high | the first call from elsewhere |
| `RFX-S-005` | AI model use by a credential that never used it | A credential with no Bedrock history invokes a model, turns model access on or prompt logging off, or makes 2 distinct look-around calls | critical if prompt logging is turned off; high with a sign of abuse (checking prompt logging, turning model access on, a failed invocation) or from both a new network and a new user agent family; otherwise medium | the first Bedrock call |
| `RFX-S-006` | App signed in from a new network | An Entra app secret with at least 3 earlier sign-ins signs in from a network it never used | medium | the first sign-in from it |
| `RFX-S-008` | Recon sweep (v2.0) | At any pace, within 24 hours: at least 5 AWS discovery actions (account, IAM, bucket, instance, secret and model listings) the credential never called before, across at least 3 services; or at least 5 GitHub repositories the token never downloaded, cloned or fetched before. A session is compared with its role's earlier sessions. | high if it also comes from a network the credential never used (outside the policy's `networks`); otherwise medium, and always medium for a credential with no history | the call that completes the sweep |
| `RFX-S-007` | Credential reported exposed (v2.0) | A provider reports the credential exposed: an open GitHub secret scanning alert in a public place, an AWS Health exposed-key event, or AWS attaching its `AWSCompromisedKeyQuarantine` policy in CloudTrail. No use is needed. A report that names only an IAM user covers every key of that user in the logs. | critical; high when the quarantine policy was attached by anyone but AWS itself (v3.0), since anyone allowed `iam:AttachUserPolicy` can attach it | the report |
| `RFX-S-009` | Posing as Reflex (v3.0) | A call carries Reflex's user agent (`reflex/`) but comes from an identity that isn't Reflex's: not the `ReflexReadOnly` or `ReflexContain` role, nor one given with `--responder`. Until v3.0 such calls were set aside unread, so copying Reflex's public user agent hid an attacker from every detector. The calls are now also examined by every other detector. | high for one call (Reflex's own `heal verify --probe` retest with the old secret looks like this, and its ledger shows it); critical for more | the first call |

## Alerts

Signals for the same credential become one alert when each is within an hour of the one before.
An alert carries:

- the highest severity of its signals;
- every reason, as one sentence each;
- the networks involved;
- up to 50 evidence record IDs;
- `next`, the `reflex explain` command to run. Its `--leaked-at` is the scanner's commit time
  when known, and otherwise the first event behind the alert. Placeholders in `<>` stand for
  things the logs don't say.

Output goes to `--out` (default `sense/`):

- `alerts.md` and `alerts.jsonl`
- `signals.jsonl`
- `baseline.json`, which can be passed back with `--baseline` next time

The exit code is **5** when any alert was raised.

## Baseline maturity (v3.0)

A network or user agent first seen in the last 3 days of the baseline (`--maturity`, `0` turns
it off) is learned as young, not known, unless it came with a tool the credential used before
then: a laptop on a new network runs the same tools, an attacker who used a stolen key quietly
for a day or two brings its own. A credential with no older history is learned as before.

Limits: an attacker who waits longer than the maturity is learned as usual; Entra sign-ins carry
no user agent, so there maturity changes nothing. On the held-out corpora it added no false
alert.

## Known networks and suppressions

`reflex sense --policy reflex.yaml` reads two parts of a [policy file](policies.md):
- **`networks`**: listed address ranges count as known places for `RFX-S-003` and `RFX-S-006`,
  for the principals they name. A burst from a known range still fires if its user agent is
  new.
- **`suppress`**: silences one detector for a principal or credential until a date.

Neither ever silences `RFX-S-001`, `RFX-S-002` or `RFX-S-004`.

## Inputs

- **Logs:** CloudTrail (S3 delivery `{"Records": [...]}`, plain or `.json.gz`), `aws cloudtrail
  lookup-events` output, Entra sign-ins in Graph's `{"value": [...]}` shape, GitHub audit-log
  exports (a JSON array or JSON lines), and a Reflex `timeline.jsonl`. Duplicate deliveries are
  dropped by record ID. Reflex's own calls are set aside and never learned.
- **`honey.yaml`:**

  ```yaml
  aws_key_ids: [AKIA...]
  github_hashed_tokens: [base64 SHA-256 of the token]
  entra_app_ids: [00000000-...]
  ```

- **Leak reports** (`--leaks`, any number):
  - gitleaks JSON or TruffleHog JSON lines;
  - GitHub secret scanning alerts, as `GET /orgs/{org}/secret-scanning/alerts` returns them
    (v2.0). An open alert is a leak for `RFX-S-002`; one in a public repository, or marked
    `publicly_leaked`, is also an exposure for `RFX-S-007`. Resolved alerts, false positives
    included, are skipped. An alert fetched with `hide_secret=true` can't be tied to logs and
    counts as unmatchable;
  - AWS Health events as EventBridge delivers them (v2.0). An exposed-key event
    (`AWS_RISK_CREDENTIALS_EXPOSED`) is an exposure. The key ID's place in the event isn't
    documented by AWS, so Sense reads AWS's own sample's `eventMetadata.publicKey`, then
    `affectedEntities` and `resources` (marked to verify).

  A raw secret in a report stays in memory. Sense keeps the AWS key ID, or the GitHub token's
  `hashed_token`, the same value the audit log records. Entra secrets can't be tied to a
  sign-in, so they are counted as unmatchable.

| `RFX-S-010` | Defences impaired (v3.0) | A credential stops, deletes or edits a CloudTrail trail or its event selectors; deletes GuardDuty, turns it off, gives it a trusted IP list or a filter that archives findings; stops AWS Config; turns off Bedrock model invocation logging; deletes VPC flow logs; turns off Security Hub; or changes the policy or lifecycle of a bucket a trail writes to (named in `CreateTrail`/`UpdateTrail` records or with `--trail-bucket`). In GitHub: secret scanning, push protection or audit log streaming turned off. | critical when it succeeded and the credential never administered those services; high for a denied attempt or a credential that did | the first call |

| `RFX-S-011` | Foothold that outlives the key (v3.0) | A credential leaves access behind: in AWS a new IAM user or console password, a changed role trust policy, a new OIDC or SAML provider or client, a Roles Anywhere trust anchor or profile, a KMS grant, an Identity Center account assignment, a Lambda permission, termination protection turned on, leaving the organization, a federation or outbound web identity token. In Entra, by an app: an app role assignment, a delegated grant or consent, a new owner, a service principal, domain federation, a federated credential. In GitHub: a deploy key, webhook, member, collaborator, self-hosted runner or app installation. Also **burn and rotate**: a user, role or console password created and deleted again within 30 minutes. Denied attempts are left to the other detectors. | critical for burn and rotate or from a network the credential never used; high for a credential with no history or doing something new; medium when it administered those services before | the first foothold |
| `RFX-S-012` | Fan-out across many networks (v3.0) | One credential used from 5 or more networks (/24 or /48) it never used, within an hour, all with one tool: a key shared out across a proxy pool, each exit too quiet to burst. A credential that already roams (5 or more known networks) with that tool is left alone. | critical from 10 networks, or for a credential that used 2 or fewer before; high otherwise | the call that reaches 5 networks |
| `RFX-S-013` | Spreading across repositories (v5.0) | One GitHub credential, within an hour, creates repositories, changes their visibility, adds or changes Actions secrets, removes or pushes past branch protection, or pushes, in 3 or more repositories; or creates a repository and changes its visibility. That is what a worm does with a token it stole. Event names: `TODO(verify)` against GitHub's audit log reference. | critical for a created repository whose visibility it changed, or for 10 repositories; high otherwise | the event that reaches 3 repositories |
| `RFX-S-014` | One of many exposed at once (v5.0) | A `--leaks` report has 5 or more credentials from one repository (secret scanning) or one commit (gitleaks, TruffleHog) within an hour. Each credential gets its own alert, which says how many came with it and points to `reflex outbreak scope`. No use is needed. Findings without a date aren't counted. | high | the last finding of the group |
| `RFX-S-015` | Integration bulk pull (v6.0) | Salesforce event logs: one connected app reads at least 10,000 rows within an hour, and that is ten times its busiest hour before the window, or includes an object it never read before. With no history, 10,000 rows is enough. | critical for User or Case, or 100,000 rows; high otherwise | the call that crossed the line |
| `RFX-S-016` | Integration tokens swept (v6.0) | Five or more integration tokens (a Salesforce connected app and the user it acts as, or an Entra service principal) first used from the same network within an hour, the network new to each. One alert per integration, saying how many came with it. | high | the fifth token's first call |
| `RFX-S-017` | Agent started by an outsider (v7.0) | Needs `--agents` (from `reflex agents inventory`), `--members` and a workflow-runs export among the logs. A run of a workflow with an injectable agent in it, started (`triggering_actor`) by someone not in the members list: their text steers an agent that holds credentials. One alert for each credential a policy can contain (an AWS access key; an Entra app, by its app ID), and one for the rest. A member's run, a gated agent and a run with no actor raise nothing. Outsiders' runs are mostly benign: this says an agent was exposed to steering, not that it was steered. | high on `pull_request_target` or with a write token; medium otherwise | the first outsider run |
| `RFX-S-018` | Secret harvest (v7.0) | One credential reads the values of 5 or more secrets within an hour, 3 or more of them never read by it before in the logs given: Secrets Manager `GetSecretValue` and `BatchGetSecretValue`, and Systems Manager `GetParameter`, `GetParameters` and `GetParametersByPath` with decryption. Denied reads are left to the other detectors. Field names: `TODO(verify)` against the CloudTrail references. | critical from 10 secrets; high otherwise | the read that reaches 5 |
| `RFX-S-019` | Phished sign-in (v8.0) | A person's successful interactive device code sign-in to Entra (`authenticationProtocol` `deviceCode` or `originalTransferMethod` `deviceCodeFlow`), when that person has no device code sign-in before the window. People who use device code for real stay quiet once it is in the logs read. The Microsoft Authentication Broker (it can register a device) or the same session used from another network within an hour makes it high. People's sign-ins never become credential events, so no earlier detector sees them. The policy asks a person (`entra.evict_person`): run `reflex sessions scope`. | high, or medium | the sign-in, or the second network |
| `RFX-S-020` | Foothold after a risky sign-in (v8.0) | Within 24 hours of a person's risky sign-in (one `RFX-S-019` would raise, or an interactive sign-in from a network they never used after at least 3 sign-ins), the same person registers a device or has one's owner added (high; one alert per device), registers security info (high), or a new GitHub OAuth token of theirs with `workflow` scope is used (medium; needs `--users` to join the GitHub login). Without a risky sign-in, nothing: people get new phones. A person who travels and registers a phone the same day raises it. | high, or medium | the registration or the token's first use |
| `RFX-S-021` | New subject minted credentials (v9.0) | A successful GitHub `AssumeRoleWithWebIdentity` whose subject the role never had before the window (the baseline learns each role's subjects). High for an owner or a repository the role never saw, or a pull request run; medium for a new branch, tag or environment of a repository it knows; medium for a subject Reflex can't parse. A role with no history raises only for an owner `--oidc` doesn't list: a new deploy is normal. The policy asks a person (`aws.close_trust`): run `reflex trust map`, then `reflex trust close`. | high, or medium | the exchange |
| `RFX-S-022` | Token exchanged off the runners (v9.0) | Needs `--oidc` with GitHub's Actions ranges or your runner networks. A successful GitHub web identity exchange from an address in neither: an OIDC token taken off its runner and traded elsewhere. One alert per role and address. Refused exchanges are left out (and some aren't logged at all). The policy revokes the role's sessions (`aws.revoke_role_sessions`); the trust waits for a person. | high | the exchange |

Each foothold is also a lineage child (Tier 2): React asks a human to remove it, and the ask
stays on the debt page until `reflex done` (see [react.md](react.md)).

Sense also reports a **quiet source**: a log source whose records stop more than 2 hours before
the others'. It is a gap (Unknown), printed with the run, never an alert and never "no activity".

## What each detector can't see

- **Spreading** reads the org audit log. `git.push` is only in streamed enterprise audit logs;
  without it, a worm that only pushes is seen only through the other actions. A worm working
  from many stolen tokens, each touching one or two repositories, fires on none of them.

- **Burst and session theft** need IPs. CloudTrail writes a service name such as
  `cloudformation.amazonaws.com` when an AWS service made the call, and those calls aren't
  compared. GitHub's `actor_ip` is only present when IP disclosure is on for the org.
- **Session theft** needs the issuing STS call in the same logs. A session whose issuing call
  isn't there is only judged by the burst rule.
- **AI spend:** these are data events, which a trail records only with a data-event selector.
  Without one, their absence means Unknown, not "no use":
  - Bedrock `StartAsyncInvoke` and bidirectional streams;
  - every `bedrock-mantle` inference call (`CreateInference`).

  Most models now turn on at first use, so the access-enablement events may never appear.
- **New network for apps** needs 3 earlier sign-ins. A freshly rotated secret has no history
  and isn't judged.
- People's own sign-ins (Entra user sign-ins) are out of scope for v0.2.
- **Footholds** are matched by event name. An attacker who makes access some other way (an
  EC2 key pair, an SSM document, an S3 bucket policy) is not named; the burst and new-place
  detectors may still see the calls.
- **Defences impaired** reads CloudTrail and the GitHub audit log. Removing Entra diagnostic
  settings is in the Azure Activity Log, which Sense doesn't read. A trail stopped by someone
  whose own records are in that trail is still seen: CloudTrail logs the `StopLogging` call.
- **Posing as Reflex** knows Reflex's GitHub and Entra identities only when they are given
  with `--responder`. `reflex explain` still sets such calls aside for the person reading it,
  and notes any that didn't come from one of Reflex's identities.
- **Reported exposed** only sees the reports it is given: Reflex doesn't poll GitHub or AWS
  Health (v2.0 non-goal). A private repository's alert is a leak, not an exposure, because
  nobody outside can read it. Entra has no exposure report Reflex reads.

Event names and formats were checked on 2026-12-11; see [verification.md](verification.md).

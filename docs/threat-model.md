# Threat model

Reflex handles leaked credentials and holds read access across clouds. That makes Reflex itself
worth attacking. This is what could go wrong and what stops it.

| Threat | What stops it | Where |
|---|---|---|
| Reflex changes something during an investigation | Read-only allowlists checked twice: in botocore `before-parameter-build` and `before-call` hooks, or the httpx request hook, before anything is sent. Writes are blocked before the network. | `safety.py`, `sources/http.py`; tests |
| React switches off the wrong credential | Tier 1 only, every action reversible with `reflex undo`; a ratify window with veto; the policy's `scope`; a never-list; caps; a kill switch; `--execute`; all re-checked when the action is carried out. The default rules made 0 wrong containments on held-out synthetic data. | `react/guards.py`; `tests/test_react_rails.py`, `tests/test_shadow_gate.py` |
| React locks out Reflex itself, or is turned against Reflex's own roles | A react policy is refused unless its never-list covers `ReflexReadOnly` and `ReflexContain`; the documented `ReflexContain` policy denies `iam:*` on `role/Reflex*`. | `shadow/policy.py`, `docs/permissions.md` |
| React makes a write it shouldn't | A separate containment allowlist: five IAM writes limited to Reflex's own inline policy names, and one Graph PATCH that may set only `accountEnabled`. Only `react/` can build such a client (tested). | `safety.py`, `react/`; tests |
| React acts in the wrong Entra tenant | The tenant comes only from `--entra-tenant`, never guessed from the scope, because an app ID is the same in every tenant. | `react/queue.py`; tests |
| Someone edits the action queue or ledger | The ledger is hash-chained; a broken chain stops every react command. | `ledger.py`, `react/state.py`; tests |
| Heal's retest leaks a working credential's token | The Entra retest has its own client that never reads a 200 response's body; the result keeps only an outcome and an error code. Tests scan every file and the CLI output for the token. | `heal/retest.py`; `tests/test_heal_gate.py` |
| Heal sends the old secret without being asked | The three retests run only with `--probe`, exactly once each, and are written to the ledger. The Entra token endpoint is on a probe-only allowlist, nowhere else. | `heal/retest.py`, `safety.check_probe_http`; tests |
| Heal grades a working credential "dead" | Any accepted retest, or an inventory that lists it as usable, is ALIVE; successful use after the cut-over stops DEAD. Tested on every combination of evidence. | `heal/prove.py`; tests |
| An attacker is listed as a consumer and handed the new secret's place | Consumers come only from events before `--until`; without it, Reflex warns. | `heal/consumers.py`, `cli.py` |
| An attacker hides behind Reflex's user agent, which is public (found in v3.0's red team) | A call is Reflex's own only with Reflex's user agent *and* one of its identities; the agent from anyone else raises `RFX-S-009` and the calls are examined | `timeline.py`, `sense/detectors.py`; `tests/test_selfdefence.py` |
| Someone frames a user by attaching AWS's quarantine policy to it | Only AWS's own attachment is a confirmed report; any other is high, not critical, and the example policy waits out the ratify window for it | `sense/logs.py`; `tests/test_selfdefence.py` |
| Decoy alerts use up the caps before the real containment | `caps.order: severity` and `reserve_critical` in the example policy | `react/queue.py`, `shadow/engine.py`; tests |
| Someone with write access rewrites the whole ledger | `reflex verify --expect HEAD` against a head written down outside the folder | `ledger.py`; tests |
| Log text the attacker chose plants a link or instruction in a page people (or AI agents) read | Every Markdown page renders log text through one function: one line, no control characters, links, HTML, code spans or table cells, URLs defanged | `text.py`; tests |
| The attacker turns logging or detection off first, so the rest is unseen | `RFX-S-010` on the call that does it; a source that goes quiet is reported as a gap; the example policy contains at once | `sense/logs.py`, `sense/detectors.py`; `tests/test_blindspots.py` |
| The attacker leaves access that outlives the key: a user, a trust policy, an identity provider, an app role, a runner | `RFX-S-011`; each is a Tier 2 ask on the debt page until marked done; burn and rotate (made and deleted within 30 minutes) is critical | `sense/logs.py`, `sense/detectors.py`, `react/state.py`; `tests/test_footholds.py` |
| A stolen key is shared across a proxy pool, each exit too quiet to burst | `RFX-S-012` fan-out: 5 new networks in an hour with one tool | `sense/detectors.py`; `tests/test_ai_era.py` |
| An AI assistant reading Reflex's output is steered by attacker text in the logs | `reflex mcp` returns log text only inside `untrusted`, made inert, with a note; it has no tool that changes anything | `mcp.py`; `tests/test_ai_era.py` |
| A leaked AI API key runs up a bill | Identified and given a playbook; use is Unknown, since Reflex reads no usage logs for it | `ai_keys.py`; `tests/test_ai_era.py` |
| Log files are deleted or edited in the bucket | `reflex logs verify` checks the export against CloudTrail's digest files (hashes and chain; not the signatures) | `sense/integrity.py`; `tests/test_blindspots.py` |
| Lineage switches off a credential the owner made, not the attacker | Only what the contained credential made from an hour before its alert onwards; every child passes the never-list and the caps; GitHub footholds are asks. | `shadow/lineage.py`; `tests/test_lineage.py` |
| A forged or stale exposure report switches off a key | Reports are read from files the operator passes; resolved alerts are skipped; the action is Tier 1 and undoable. | `sense/inputs.py`, `sense/detectors.py`; `tests/test_leakwatch.py` |
| A secret scanning alert's secret is written out | It is classified and hashed in memory like a scanner finding; only the key ID or `hashed_token` is kept (tested over every output). | `sense/inputs.py`; `tests/test_leakwatch.py` |
| A shrunk policy is applied without review and breaks a workload | Shrink never applies anything; each policy lists what it can't see (data events, `iam:PassRole`, rare work). | `shrink.py`; `tests/test_shrink.py` |
| The debt page reads as clean because a source was missing | Every folder not given is listed under "Not read"; an unknown child stays open. | `heal/debt.py`; tests |
| The race touches a real account, or a simulated number is read as a live one | The race package imports nothing that can reach a network (tested, and a race runs with the network switched off). Its containment goes through the containment allowlist against in-memory IAM and Graph. `race.json`, `race.html` and the results say "Simulated". | `race/`, `react/simulated.py`; `tests/test_race_engine.py` |
| The race replay runs content from a race file | The embedded race data escapes `<`; the page inserts text only as text; its CSP allows its own inline code and nothing from the network. | `race/replay.py`; `tests/test_race_replay.py` |
| The leaked secret ends up on disk, in logs or in a report | Read only from stdin or a file; refused on the command line (exit 3, and the user is told it's now in shell history). Held in a `Secret` that prints as `[REDACTED]` and can't be pickled. A logging filter redacts it. Only derived values are stored. | `intake.py`; tests scan every output |
| CloudTrail logged a session token, and a fixture commits it | Session tokens and similar values are scrubbed from CloudTrail events before recording; `reflex sanitize` refuses fixtures that still look like they hold secrets; gitleaks runs on every commit. | `sources/aws.py`, `sanitize.py`, `.gitleaks.toml` |
| Reflex's own identity is over-privileged | `reflex doctor` simulates or reads Reflex's own permissions and raises `RFX-R-007` on any write. | `doctor.py` |
| Reflex's activity is mistaken for the attacker's, or hides it | Every Reflex call carries its user agent; the timeline moves those calls to a separate section; the release gate counts any that leak into the suspect timeline. | `timeline.py`, `gate.py` |
| An attacker uses the leaked credential to mislead Reflex | Reflex identifies and traces with its own credentials, not the leaked one. The GitHub probe is the only exception: opt-in, and recorded. | `providers/` |
| A tampered case file | The ledger is hash-chained; `reflex verify` reports the first broken line. | `ledger.py` |
| An HTML report runs attacker-controlled content (user agents, names) | Jinja autoescaping and a CSP with no scripts. | `report/templates/case.html.j2`; escaping test |
| A replay fixture is mistaken for real evidence | Fixtures carry `synthetic: true`; the report says so at the top. | `report/` |
| Reflex assumes a role it shouldn't | It only assumes its own responder role, by name; anything else raises. | `sources/aws.py`; test |

Out of scope for v0.1: protecting the machine Reflex runs on, and the case folder after it's
written (it's created with owner-only permissions on POSIX).

# Results: v3.0 Contested

> **Simulated. Never run against a real account.** Every number here comes from Reflex's
> synthetic organisations (`reflex corpus`) and its race (`reflex race`). Nothing has run
> against AWS, Entra or GitHub.

Every race is in [results-v3.0-races.md](results-v3.0-races.md) and `results-v3.0.json`,
written by `reflex race bench --release 3.0` on held-out seeds 111 to 120. The gate is at the
end.

## The adversaries

Six attackers who have read Reflex's source (docs/race.md says what each does), each run at
both speeds on ten seeds against `react-v2` (v2.0.0, replayed with its own policy, detectors and
trust) and `react-v3` (the example policy as v3.0 ships it).

| Adversary | What it tries | `react-v2` | `react-v3` |
|---|---|---|---|
| `camouflage` | Every call with Reflex's user agent | No alert in 20/20; 26 objective calls | Alert in 20/20; 4 |
| `blinder` | Stops the trail first | No alert in 20/20; 26 | Alert in 20/20, held at the alert; 3 |
| `framer` | Attaches AWS's quarantine policy to two production users | 40 actions on keys it never held | 0 |
| `flooder` | Four decoy keys first, then footholds and the real work | The leaked key never contained | Contained in 20/20, within the ratify window |
| `sleeper` | Uses the key quietly for two days first | 16 objective calls | 4 |
| `persister` | An OIDC provider trusted by an admin role, then waits | No alert in 20/20; 40 footholds unseen | 40 alerted and asked |

Objective calls are medians: working calls toward the attacker's goal before it is locked out.

### What it cost

- **Decoys.** Against the flooder, v3.0 keeps three of six actions an hour for critical alerts,
  and the decoys' alerts are high, not critical. One to three of the four decoy keys are capped
  and stay working, for a human, in 20 of 20 races (36 keys in all). v2.0.0 switched every decoy
  off and left the real key on. That's the trade. Each capped decision is in the decisions
  file with its reason, and the next alert on that key is decided again.
- **Footholds stay.** v3.0 asks; it removes nothing. Every foothold is still there at the end of
  the race, listed as an ask and on the debt page.
- **The race is still mostly lost.** Logs take minutes and the ratify window 15, so a fast
  attacker reaches its objective first: Reflex wins only against the persister (who waits) and
  in 9 of 20 blinder races. v3.0 stops the adversaries from widening that window; it doesn't
  shorten it.

## Changes the races forced

The first runs showed gaps, and each was fixed before the held-out run:

- **Caps.** v3.0's first caps (4 an hour, 2 kept for critical) gave a plain high-severity
  incident one action fewer than v2.0. They are now 6 an hour and 12 a day with 3 kept, so
  non-critical alerts keep v2.0's 3.
- **Late decisions.** Decisions don't come in event order: logs arrive late. Decoys whose
  records came in first each found an emptier hour and filled the cap before the critical alert.
  With `order: severity`, a decision now counts actions on both sides of its time.
- **The blinder** made role sessions after the trail stopped, which no log showed. A blinding
  call now holds the whole user (`ReflexDenyAll`), not only its key.
- **Maturity.** The first version learned nothing new for 3 days and raised 394 false alerts
  on the held-out corpora, against v2.0's 95. Trusting a new network that came with a tool the credential used
  before brought that back to v2.0's level.
- **The corpus scorer** never fed `RFX-S-010` and `RFX-S-011` their records, so their benign
  cost was measured as zero without being measured. Fixed; it is still zero.

## v2.0's attackers

The four v2.0 attackers, both speeds, ten seeds: `react-v3` makes no attacker's objective easier
and alerts no later than `react-v2` in any race (checked per race in the gate). The GitHub token
alerts at 6 minutes (median) instead of 10; `RFX-S-011` also flags its deploy key and webhook.

## Benign cost

| Held-out corpora, 11,080 benign credential-days | v2.0 (`react-v2`) | v3.0 (`react-v3`) |
|---|---|---|
| Actions on credentials never attacked | 0 | 0 |
| Asks | 9 | 9 |
| False alerts | 95 | 95 |

`RFX-S-009` to `RFX-S-012` raised no false alert. The benign generator does little IAM
administration, so `RFX-S-011`'s figure says less than the others'.

## The gate (BUILD_PLAN 23.6)

| Gate | Target | Result |
|---|---|---|
| Not hidden | Camouflage and blinder: `react-v3` alerts in every race | 40/40 |
| Not framed | Framer: 0 actions on credentials it never held | 0 |
| Not starved | Flooder: critical containment not delayed by the caps | 20/20 contained within the ratify window, none capped |
| Footholds seen | Persister: every foothold alerts and is an ask | 40/40 |
| Benign cost | 0 actions on credentials never attacked; beside v2.0's | 0; 95 false alerts and 9 asks, as v2.0 |
| Read-only | No new write operation; MCP exposes no containment | Allowlists unchanged since v1.0.0 (pinned); MCP has six read tools |
| Deterministic, sealed, honest | v1.0's and v2.0's results reproduce; releases attested | Pinned in `test_race_bench`, `test_v2_gate`, `test_contested`; `release.yml` |
| Live | Not measured | Not measured |

Checked in CI by `tests/test_v3_gate.py`.

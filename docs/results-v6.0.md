# Results: v6.0 vendor races

> **Simulated. Never run against a real account.** A vendor is breached and its tokens
> into a fake company go with it. The attacker pulls Salesforce, reads mail, searches
> what it took for keys and uses them within minutes. Written by `reflex race bench
> --release 6.0`; every race replays from its seed.

Seeds 111 to 120 (held out), 30 races. The race ends 48 hours after the vendor's notice.

| Contender | Records taken (median) | Keys from the loot used | Keys from the loot stolen | Everything dead after the theft (median of all races) | Races not over | Still working at the end |
|---|---|---|---|---|---|---|
| `manual` | 365,845 | 55 of 55 | 55 | never | 10 of 10 | 55 |
| `react-v5` | 365,845 | 55 of 55 | 55 | never | 9 of 10 | 33 |
| `react-v6` | 62,175 | 36 of 55 | 36 | 5.2 h | 0 of 10 | 0 |

## What the contenders do

- `manual`: acts on the vendor's notice, 30 minutes after it and one task every 20 minutes: disables the vendor's Entra and GitHub apps and rotates the secrets it gave the vendor. The platform revokes the vendor's Salesforce tokens. It never learns what was in the cases.
- `react-v5`: the same, and v5.0's React: a stolen AWS key that is used raises an alert, and React contains it after the 15-minute ratify window.
- `react-v6`: Salesforce event logs raise the bulk pull or integration sweep alert. The on-call person scopes the vendor and declares outbreak mode, so React disables the Entra app; people block the Salesforce and GitHub apps; `reflex vendor loot` runs over an export of the cases and React contains the AWS keys it finds; the rest are rotated after the grant that read them is blocked.

## The gate (BUILD_PLAN 26.6)

`react-v6` in 10 races: blocked the Salesforce grant before rotating what it read in 10 of 10; every stolen credential and grant dead in 10 of 10; 0 still working at the end.

## Where v6.0 still loses

`react-v6` first alerted a median 3.2 h after the theft. By then the attacker had pulled the first rows and used any key it found in them: 36 keys from the loot were used before Reflex could act, across 10 races. Event log files arrive hourly, and a script uses a key in minutes. Those are published as losses, not hidden.

## Assumed, not measured

- The attacker pulls 200 to 800 rows a minute, reads 60 mail items a minute and uses a key 1 to 8 minutes after finding it; it uses a secret from the vendor's store 30 to 360 minutes after the theft.
- The vendor's notice comes 2 to 5 days after the theft; the platform revokes its Salesforce tokens up to 6 hours later.
- Salesforce event logs can be read 60 minutes after the calls (hourly files); the on-call person acts 30 minutes after an alert; an export and loot run takes 45 minutes. TODO(verify): event log delivery times.
- This race works above the logs: it doesn't run Reflex's detectors. The bulk pull and integration sweep detectors are tested on their fixtures (docs/detectors.md).
- The company, the vendor, the attacker and the people are a model. Live: not measured.

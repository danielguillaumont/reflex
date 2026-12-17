# Results: v5.0 outbreak races

> **Simulated. Never run against a real account.** A poisoned action version runs in a
> fake org's jobs until the IOC is public; a worm takes every secret those runs expose,
> pushes to every repository a stolen token can write, and re-reads rotated values
> through any reader still alive. Written by `reflex race bench --release 5.0`; every
> race replays from its seed.

Seeds 111 to 120 (held out), 30 races. Each contender has the same people, one task every 20 minutes from 30 minutes after the IOC; the race ends 48 hours after it.

| Contender | Stolen (median) | Re-stolen after rotation | Repositories pushed to (median) | All dead after the IOC (median) | Races not over in 48 h | Still working at the end |
|---|---|---|---|---|---|---|
| `manual` | 20 | 128 | 10 | - | 10 of 10 | 154 |
| `react-v3` | 20 | 70 | 10 | - | 10 of 10 | 53 |
| `react-v5` | 20 | 0 | 10 | 7.5 h | 0 of 10 | 0 |

## What the contenders do

- `manual`: rotates every secret the affected repositories hold, and cleans every repository the worm pushed to, in name order, once each.
- `react-v3`: the same people, and v3.0's React: an AWS key or Entra app the worm uses raises an alert, and React contains it after the 15-minute ratify window, under the example policy's caps (3 an hour, 10 a day).
- `react-v5`: v5.0. The people follow `reflex outbreak plan`: a credential is rotated only when nothing still live can read it, so readers (tokens that can write repositories, keys that can read Secrets Manager) and pushed repositories go first. Outbreak mode contains every Confirmed AWS key and Entra app, wave by wave, under `caps.outbreak: 20`. The spreading alert shows each push.

## The gate (BUILD_PLAN 25.6)

`react-v5` in 10 races: re-stolen 0 times; 0 stolen credentials still working at the end; every stolen credential dead in 10 of 10.

## What this doesn't show

- The org, the worm and the people are a model, not a measurement. Live: not measured.
- This race works above the logs: it doesn't run Reflex's detectors. It assumes an alert 2 minutes after the worm uses a stolen key, and the spreading alert 5 minutes after each push. The detectors themselves are tested on their fixtures, and the v1.0 to v3.0 races run them on logs.
- `manual` and `react-v3` never learn that a value they rotated was taken again: they have no list of who can read what. That is the difference being measured.
- Containment (deactivating a key) hands out no new value, so it can't be re-stolen. Rotation does, which is why the order matters.

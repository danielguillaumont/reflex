# Results: v7.0 agent races

> **Simulated. Never run against a real account.** An attacker steers an org's AI agent
> and takes what it holds: an AWS key, a model key, sometimes a deploy token. It uses the
> key within seconds, reads every secret the key can, and leaves footholds. Written by
> `reflex race bench --release 7.0`; every race replays from its seed.

Seeds 111 to 120 (held out), 40 races, each 48 hours. The attacker steered an agent in 9 of 10 races; against `hardened` in 7.

| Contender | Credentials stolen | Used before anything stopped them | AWS keys or sessions used | Minutes the attacker held working credentials (median) | Footholds left | False containments | Everything stolen dead (median of all races) | Races not over |
|---|---|---|---|---|---|---|---|---|
| `manual` | 87 | 87 | 24 | 12,169 | 15 of 15 | 0 | never | 6 of 10 |
| `react-v6` | 87 | 87 | 24 | 815 | 0 of 15 | 0 | 166 min | 0 of 10 |
| `react-v7` | 37 | 31 | 4 | 81 | 0 of 2 | 81 | 51 min | 0 of 10 |
| `hardened` | 24 | 24 | 8 | 111 | 0 of 3 | 0 | 55 min | 0 of 10 |

A race where nothing was stolen counts as everything dead at 0 minutes. Minutes held add up every stolen credential's working time, until it was contained, rotated or expired, or the race ended.

## What the contenders do

- `manual`: rotates what was stolen once the theft is reported, 6 to 36 hours later, starting 30 minutes after the report and one credential every 20 minutes. Rotating a key doesn't remove the IAM users it made, and nobody looks for them.
- `react-v6`: a stolen AWS key's use raises an alert 5 minutes later (CloudTrail delivery); React contains it after the 15-minute ratify window, and lineage asks a person to remove its footholds. 30 minutes after the alert people scope the agent and declare outbreak mode: React contains every stolen AWS key, people rotate the rest.
- `react-v7`: also contains an injectable agent's AWS key when an outsider starts it on a pull request's target or with a write token (the agent-started-by-an-outsider alert, high), and a key that reads five or more new secrets within an hour (the secret harvest alert). Strangers start agents too: each containment of a key nobody stole is a false containment, which a person undoes 30 minutes to 4 hours later.
- `hardened`: `react-v7` after `reflex agents harden`: every injectable agent is gated to members, its AWS key is an OIDC session that lasts 60 minutes, and it reads only the one secret it needs. Outsiders can't start it, so nothing alerts on them. The attacker plants text and waits for a member to hand it to the agent.

## The gate (BUILD_PLAN 27.6)

`react-v7` in 10 races: 37 credentials stolen against 87 for `react-v6`; 0 footholds left; everything stolen dead in 10 of 10.

## Where v7.0 still loses

- **False containments.** `react-v7` contained 81 keys that nobody had stolen, across 10 races, after 849 outsider alerts. Each one stops an agent until a person undoes it. Most outsiders are benign; that is the price of acting on who started a run rather than on what the key did.
- **Used before anything stopped them.** 31 stolen credentials were used before containment or rotation: a model key or a deploy token has no reversible action, so people rotate it, in tens of minutes.
- **Hardening isn't everything.** `hardened` was still steered in 7 of 10 races, through text a member handed the agent, and 24 credentials were used. It is the only contender with no false containments.

## Assumed, not measured

- An injection attempt works with probability 0.35; the attacker tries up to 8 times, 60 to 900 seconds apart. Against gated agents it plants 1 to 3 texts, a member runs the agent on each 10 minutes to 6 hours later, and each works with probability 0.25.
- Strangers start injectable agents 10 to 60 times a day.
- The agent hands over what it holds within 5 to 30 seconds; the attacker uses each credential 5 to 60 seconds later, reads a secret every 2 to 6 seconds, and leaves a foothold with 50% of the AWS keys it uses.
- CloudTrail records can be read 5 minutes after the call; a run is in the runs export within 60 seconds. TODO(verify): CloudTrail delivery times.
- A workflow's GITHUB_TOKEN expires when its job ends, so it is left out.
- This race works above the logs: it doesn't run Reflex's detectors. The two new detectors are tested on their fixtures (docs/detectors.md).
- The org, its agents, the strangers, the attacker and the people are a model. Live: not measured.

# Results: v8.0 session races

> **Simulated. Never run against a real account.** A device code phishing campaign
> against an org's people: Entra, GitHub and IAM Identity Center. A person who approves
> a code hands over a session; the attacker registers a device, adds a method, and
> reaches GitHub and AWS through single sign-on. Written by
> `reflex race bench --release 8.0`; every race replays from its seed.

Seeds 111 to 120 (held out), 40 races, each 7 days. 123 lures, 37 people phished; with device code blocked in Entra, 5.

| Contender | People phished | Attacker hours (all people) | Attacker hours per person (median) | Uses after a password reset | Got back in after a revoke or reset | Footholds left at the end | Alerts on people's own device code | Everyone evicted (median of all races) | Races not over |
|---|---|---|---|---|---|---|---|---|---|
| `manual` | 37 | 5,259 | 153.2 | 739 | 14 | 82 of 84 | 0 | never | 10 of 10 |
| `revoke` | 37 | 4,385 | 147.9 | 1497 | 46 | 75 of 81 | 15 | never | 9 of 10 |
| `react-v8` | 37 | 108 | 2.4 | 4 | 0 | 0 of 80 | 15 | 7.5 h | 0 of 10 |
| `blocked` | 5 | 339 | 0.0 | 0 | 0 | 2 of 8 | 0 | 0.0 h | 1 of 10 |

Attacker hours add up every phished person's hours with anything that worked: a session, a device, an OAuth token, a portal or role session. Everyone evicted is from the first phish until the last foothold ends; a race with nobody phished is over at 0. A race not over had something still working, or planted, when the week ended.

## What the contenders do

- `manual`: 50% of phished people report it, 6 to 72 hours later; the helpdesk resets the password 30 minutes after. Nobody looks at devices, methods, GitHub or AWS.
- `revoke`: on a person's first alert or report, revoke their sign-in sessions, then reset the password 10 minutes later: the common playbook. Each alert on a person using device code for real costs them a revoke and a reset too.
- `react-v8`: 30 minutes after the first alert (or a report), scope the campaign by its network (30 minutes), then 3 people evict person by person in the order that holds, 10 minutes a step: devices, methods, sessions, password; OAuth tokens, then what they pushed; portal sessions, then role sessions. Every 6 hours, status and scope again: a foothold used after its step is evicted again, and newly found people are added.
- `blocked`: `react-v8` with device code sign-in blocked in Entra by Conditional Access (`reflex sessions check`). Entra lures stop working. GitHub and Identity Center lures still work, and raise no Entra alert. A person who starts using device code for real this week is blocked too.

## The gate (BUILD_PLAN 28.6)

`react-v8` in 10 races: 4 uses after a reset against 1497 for `revoke`; 0 times back in against 46; 0 footholds left against 75; everyone evicted in 10 of 10.

## Where v8.0 still loses

- **Hours before anyone acts.** `react-v8` gave the attacker 108 hours across 10 races. The alert, the on-call and the scope come first, and until the first step everything the attacker took works. Eviction itself is minutes a person.
- **Alerts on real users.** 15 alerts were on people who started using device code for real. Scope by network leaves them out of the eviction, but someone has to look; `revoke` would revoke and reset each of them (counted, not modelled).
- **Blocking isn't everything.** With Entra's device code blocked, 5 people were still phished through GitHub and IAM Identity Center, which have no such switch; with no Entra alert, only a report starts the response: races not over, 1 of 10. 15 people who needed device code were blocked.

## Assumed, not measured

- 8 to 20 of 40 to 80 people get a lure over 12 hours; a lure works with probability 0.3. 8% of people use device code for real; 0 to 3 start this week.
- After an Entra lure the attacker registers a device with probability 0.8 within 2 to 15 minutes, and adds a method with probability 0.4. With self-service password reset on (half the orgs), that method resets the password back. A device's token survives a revoke and a reset: Microsoft's revoke documentation doesn't say it ends a Primary Refresh Token, and incident reports say it doesn't. TODO(verify).
- An Identity Center portal session lasts 8 hours, a role session 1. TODO(verify): the defaults.
- Sign-ins can be read 5 minutes after, audit records 15. TODO(verify): Entra log latency.
- This race works above the logs: it doesn't run Reflex's detectors. The two new detectors are tested on their fixtures (docs/detectors.md).
- The org, its people, the attacker and the responders are a model. Live: not measured.

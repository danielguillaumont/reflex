# Arc, the console

`reflex console` shows one folder of Reflex output as one incident, in the browser. It reads
what Sense, Shadow, React, Heal and the race wrote, and changes nothing.

```bash
uv run reflex sense logs/*.json --out out/sense
uv run reflex console out/
```

It prints a link like `http://127.0.0.1:53712/<token>/` and opens it. Rerun Sense and reload to
see new output. To hand the view to someone else, write it as one file:

```bash
uv run reflex console out/ --export incident.html
```

The file opens offline and makes no request. It holds the incident's data: treat it like the
case folder it came from.

## The views

| Key | View | Shows |
|---|---|---|
| 1 | **Arc** | The incident as the reflex arc runs: leak, first use, alert, containment, dark. Solid is seen in the data; dashed amber is unknown, with what would settle it |
| 2 | **Timeline** | Attacker, logs and Reflex in lanes. Each attacker call is drawn from when it happened to when its log could be read. Play it back; zoom to the first minutes |
| 3 | **Blast** | The leaked credential at the centre, what the attacker held or made around it, footholds outside. Pick one for its actions and commands |
| 4 | **Queue** | Each action from queued to due to applied, the ratify window as a band, the caps as slots with the reserve marked, and what a cap held back |
| 5 | **Gaps** | What was read and what wasn't, defences impaired, the ledger head with its `verify --expect` command |
| 6 | **Asks** | Steps only a human takes, each with its `reflex done` command |
| 7 | **Outbreak** | v5.0: every exposed credential as a cell coloured by state (open, contained, marked, proven dead, still working), a completeness meter, the waves with their commands, and the spread over time ([outbreak.md](outbreak.md)) |
| 8 | **Vendor** | v6.0: a third party's grants coloured by reach with their standing risks, the hunt's matches, and the credentials loot found (values never kept). On a vendor race: how long each grant and stolen key worked, and what happened ([vendor.md](vendor.md)) |
| 9 | **Agents** | v7.0: each AI agent, who can steer it, what it holds (values never kept) and its risks, with the commands to harden and check. On an agent race: the org's agents, how long each stolen credential worked, the footholds, and every false containment ([agents.md](agents.md)) |
| 0 | **Sessions** | v8.0: each phished person, what the attacker holds (devices, methods, sessions, OAuth tokens, portal and role sessions, graded), and the eviction steps in order with the next `mark` command; status and gaps. On a session race: how long each foothold worked, every step and every time the attacker got back in ([sessions.md](sessions.md)) |
| T | **Trust** | v9.0: every AWS role and Entra application a GitHub token can mint into, coloured by reach, with the subjects each minted for, which the narrowed trust keeps, and the close steps in order with the next `mark` command; status and gaps. On a trust race: when the attacker had each role, every revoke and narrowing, and every deploy a narrowed trust refused ([trust.md](trust.md)) |

Ctrl-K (or `/`) opens the palette: jump to a view, find a credential, copy a command. `?` lists
the keys. Colour follows the brand: heat is the attacker, ice is Reflex, amber is look here.

## What it reads

| Kind | File |
|---|---|
| Alerts | `alerts.jsonl` (Sense, React) |
| Decisions | `decisions.jsonl` (Shadow) |
| Actions, asks, ledger | `actions.json`, `asks.json`, `ledger.jsonl` (React state) |
| Cases | `case.json` (Explain) |
| Debt | `debt.json` (Heal) |
| A race | `race.json` (`reflex race run`) |
| An outbreak (v5.0) | `exposure.json`, `plan.json`, `marks.jsonl` (`reflex outbreak`), `outbreak.json` (a declaration, in the state folder), `prove-dead.json` (Heal), `outbreak-race.json` (`reflex race outbreak`) |
| A third party (v6.0) | `grants.json` (`reflex vendor grants`), `hunt.json` (`reflex vendor hunt`), `loot.jsonl` (`reflex vendor loot`), `vendor-race.json` (`reflex race vendor`) |
| AI agents (v7.0) | `agents.json` (`reflex agents inventory`), `agent-race.json` (`reflex race agents`) |
| Trusts (v9.0) | `trust.json` (`reflex trust map`), `close.json` and `close-status.json` (`reflex trust close`, `status`), `trust-race.json` (`reflex race trust`) |

Whatever isn't there is listed as **not read**. A missing source is a gap, not a sign that
nothing happened. `--policy reflex.yaml` adds the policy's caps to the Queue view; a race
brings its own.

## Why it is safe to run

Local web pages are attacked through the browser: any site you visit can send requests to
`127.0.0.1`, and DNS rebinding can make them look same-origin. So:

- it listens on `127.0.0.1` only, on a random port unless `--port` is given;
- every request, assets included, needs the random token in the link; it lives in memory, and
  requests are never logged;
- the `Host` header must be `127.0.0.1:<port>` or `localhost:<port>`, so a rebound name is
  refused (421), and a request marked `Sec-Fetch-Site: cross-site` is refused (403);
- it answers `GET` and `HEAD` only (405 otherwise), and serves a fixed list of files: no path
  comes from the request;
- every response carries a CSP with no inline script or style, `frame-ancestors 'none'`,
  `nosniff`, `no-referrer` and `no-store`, and no CORS headers;
- log text is cleaned before it reaches the page (control and bidi characters removed, links
  and script schemes broken), and the page sets text only as text.

It has no button that changes anything. Where an action is possible, it shows the command to
run (`reflex undo`, `reflex done`, a veto), so a human runs it, with the usual rails.

Each rule has a test in `tests/test_console.py`.

## The showroom

`scripts/build_site.py` builds a static site from the published, simulated results:

```bash
uv run python scripts/build_site.py --out _site
```

- `index.html`: what Reflex does, the contested race's scoreboard from
  `docs/results-v3.0.json`, and the races to open. No script; its CSP allows its one style by
  hash.
- `races/<adversary>-<contender>.html`: Arc on each adversary's race at seed 111, against v3.0
  and against v2.0.0's behaviour, exported as one file with a link back.
- The vendor race (v6.0) and the outbreak race (v5.0): their scoreboards from
  `docs/results-v6.0.json` and `docs/results-v5.0.json`, and `races/vendor-<contender>.html` and
  `races/outbreak-<contender>.html`, Arc on each contender's race at seed 111.
- The agent race (v7.0): its scoreboard from `docs/results-v7.0.json`, and
  `races/agents-<contender>.html`, Arc's Agents view on each contender's race at seed 112 (at
  seed 111 the attacker never steers an agent).
- The session race (v8.0): its scoreboard from `docs/results-v8.0.json`, and
  `races/sessions-<contender>.html`, Arc's Sessions view on each contender's race at seed 111.
- The trust race (v9.0): its scoreboard from `docs/results-v9.0.json`, and
  `races/trust-<contender>.html`, Arc's Trust view on the `squat` race at seed 111.

Every page says Simulated. Nothing loads from elsewhere. `.github/workflows/pages.yml` builds it
on every push to `main` and deploys it to GitHub Pages, with each action pinned by commit. It
deploys only once Pages is switched on in the repository's settings, with GitHub Actions as the
source.

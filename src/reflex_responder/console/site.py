"""The showroom (BUILD_PLAN 24.2): a static site built from Reflex's published, simulated results.

- ``index.html``: the brand, what Reflex does, the contested race's scoreboard (from
  ``docs/results-v3.0.json``), and the races to open.
- ``races/<adversary>-<contender>.html``: Arc on one race, self-contained (``export``).
- v6.0: the vendor race's scoreboard (from ``docs/results-v6.0.json``) and
  ``races/vendor-<contender>.html``, Arc's Vendor view on one vendor race.
- v7.0: the agent race's scoreboard (from ``docs/results-v7.0.json``) and
  ``races/agents-<contender>.html``, Arc's Agents view on one agent race.
- v8.0: the session race's scoreboard (from ``docs/results-v8.0.json``) and
  ``races/sessions-<contender>.html``, Arc's Sessions view on one session race.
- v5.0: the outbreak race's scoreboard (from ``docs/results-v5.0.json``) and
  ``races/outbreak-<contender>.html``, Arc's Outbreak view on one outbreak race.

Every page says Simulated. Nothing loads from elsewhere; links out go only to the repository.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import statistics
import tempfile
from pathlib import Path
from typing import Any

from reflex_responder import __version__
from reflex_responder.console.server import export, static
from reflex_responder.race.engine import Settings, run
from reflex_responder.race.scenarios import ADVERSARIES

REPO = "https://github.com/danielguillaumont/reflex"
SEED = 111  # the first held-out seed: the published races
CONTENDERS = ("react-v3", "react-v2")
WHAT = {
    "camouflage": "Every call carries Reflex's own user agent",
    "framer": "Quarantines two production users it never held",
    "flooder": "Four decoy keys first, then footholds and the real work",
    "blinder": "Stops the trail, then works in the dark",
    "sleeper": "Used the key quietly for two days first",
    "persister": "Leaves an identity provider behind, then waits",
}


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _sha(text: str) -> str:
    return base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode()


def scoreboard(results: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per adversary: what v2.0.0 and v3.0 did, from the published races."""
    rows = []
    for adversary in ADVERSARIES:
        row: dict[str, Any] = {"adversary": adversary, "what": WHAT[adversary]}
        for contender in ("react-v2", "react-v3"):
            rs = [
                r
                for r in results["contested"]
                if r["attacker"] == adversary and r["contender"] == contender
            ]
            row[contender] = {
                "races": len(rs),
                "alerted": sum(not r["hidden"] for r in rs),
                "objective": statistics.median(r["objective_calls"] for r in rs),
                "framed": sum(r["benign_actions"] for r in rs),
                "contained": sum(r["delay_alert_to_contain"] is not None for r in rs),
                "footholds_asked": sum(len(r["footholds_asked"]) for r in rs),
            }
        rows.append(row)
    return rows


ARC_SVG = """<svg class="arc" viewBox="0 0 1000 220" role="img" aria-label="The reflex arc">
<path class="calm" d="M20 140H430"/><path class="heat" d="M430 140L470 30"/>
<path class="ice" d="M470 30L516 196L548 140"/><path class="after" d="M548 140H980"/>
<g class="stages">
<text x="60" y="186">LEAK</text><text x="250" y="186">FIRST USE</text><text x="440" y="20">ALERT</text>
<text x="600" y="186">CONTAIN</text><text x="860" y="186">PROVEN DEAD</text></g></svg>"""

MARK = """<svg class="mark" viewBox="0 0 64 64" aria-hidden="true"><rect width="64" height="64" rx="14"
class="mbg"/><path class="mc" d="M9 37H22"/><path class="mh" d="M22 37L29 11"/>
<path class="mi" d="M29 11L36 50L41 37"/><path class="ma" d="M41 37H55"/></svg>"""

STYLE = """
* { box-sizing: border-box; }
body { margin: 0; background: var(--char); color: var(--bone); font: 16px/1.6 var(--body);
  background-image: linear-gradient(#15110E 1px, transparent 1px),
    linear-gradient(90deg, #15110E 1px, transparent 1px); background-size: 28px 28px; }
a { color: var(--ice); }
.sim { background: var(--amber); color: var(--char); text-align: center; padding: 7px 16px;
  font: 700 12px/1.3 var(--mono); letter-spacing: 0.08em; text-transform: uppercase; }
.wrap { max-width: 1120px; margin: 0 auto; padding: 0 24px; }
header.hero { padding: 64px 0 24px; }
.lockup { display: flex; align-items: center; gap: 18px; }
.mark { width: 64px; height: 64px; }
.mark path { fill: none; stroke-width: 4.5; stroke-linecap: round; stroke-linejoin: round; }
.mbg { fill: var(--soot); stroke: var(--seam); } .mc { stroke: var(--bone); }
.mh { stroke: var(--heat); } .mi { stroke: var(--ice); } .ma { stroke: var(--bone); stroke-opacity: .45; }
.word { font: 700 64px/1 var(--display); letter-spacing: .14em; }
.word b { color: var(--heat); font-weight: 700; }
h1 { font: 700 44px/1.05 var(--display); text-transform: uppercase; letter-spacing: .03em;
  margin: 34px 0 10px; max-width: 900px; }
.lede { color: var(--ash); font-size: 19px; max-width: 760px; margin: 0; }
.arc { width: 100%; height: auto; margin: 28px 0 8px; }
.arc path { fill: none; stroke-width: 6; stroke-linecap: round; stroke-linejoin: round; }
.arc .calm { stroke: var(--bone); stroke-opacity: .35; }
.arc .heat { stroke: var(--heat); filter: drop-shadow(0 0 8px rgba(255,90,31,.6)); }
.arc .ice { stroke: var(--ice); filter: drop-shadow(0 0 8px rgba(127,209,255,.5)); }
.arc .after { stroke: var(--ice); stroke-opacity: .5; }
.arc path { stroke-dasharray: 1200; animation: draw 2.2s ease-out backwards; }
.arc .heat { animation-delay: .6s; } .arc .ice { animation-delay: .9s; } .arc .after { animation-delay: 1.2s; }
@keyframes draw { from { stroke-dashoffset: 1200; } }
.stages text { fill: var(--ash); font: 600 13px var(--mono); letter-spacing: .12em; }
h2 { font: 700 26px/1.1 var(--display); text-transform: uppercase; letter-spacing: .06em;
  margin: 64px 0 8px; }
.sub { color: var(--ash); margin: 0 0 20px; max-width: 760px; }
.steps { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; }
.step { background: var(--soot); border: 1px solid var(--seam); border-radius: 14px; padding: 18px; }
.step b { display: block; font: 700 20px/1.2 var(--display); letter-spacing: .08em;
  text-transform: uppercase; margin-bottom: 6px; }
.step.h { box-shadow: inset 0 3px 0 var(--heat); } .step.i { box-shadow: inset 0 3px 0 var(--ice); }
.step.a { box-shadow: inset 0 3px 0 var(--amber); } .step.b { box-shadow: inset 0 3px 0 var(--bone); }
.step p { margin: 0; color: var(--ash); font-size: 14.5px; }
table { width: 100%; border-collapse: collapse; background: var(--soot); border: 1px solid var(--seam);
  border-radius: 14px; overflow: hidden; font-size: 14.5px; }
th, td { text-align: left; padding: 12px 14px; border-top: 1px solid var(--seam); vertical-align: top; }
th { border-top: 0; color: var(--ash); font: 600 11.5px var(--mono); letter-spacing: .08em; text-transform: uppercase; }
td.n { font: 700 18px var(--display); letter-spacing: .04em; white-space: nowrap; }
.hot { color: var(--heat); } .cold { color: var(--ice); } .amber { color: var(--amber); }
td small { display: block; color: var(--ash); font: 12px var(--mono); }
.races { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 14px; }
.race { background: var(--soot); border: 1px solid var(--seam); border-radius: 14px; padding: 16px 18px; }
.race b { font: 700 20px/1.2 var(--display); letter-spacing: .08em; text-transform: uppercase; }
.race p { color: var(--ash); margin: 4px 0 12px; font-size: 14px; }
.race a { display: inline-block; margin-right: 8px; text-decoration: none; font: 600 12.5px/1 var(--mono);
  border: 1px solid var(--seam); border-radius: 8px; padding: 8px 10px; }
.race a.v3 { color: var(--char); background: var(--ice); border-color: var(--ice); }
.race a:hover { border-color: var(--bone); }
pre { background: #0A0908; border: 1px solid var(--seam); border-radius: 12px; padding: 16px 18px;
  overflow-x: auto; font: 13.5px/1.7 var(--mono); color: var(--bone); }
.trust { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; }
.trust div { border-left: 3px solid var(--ice); padding: 2px 0 2px 14px; color: var(--ash); }
.trust b { color: var(--bone); display: block; }
footer { margin: 72px 0 40px; padding-top: 18px; border-top: 1px solid var(--seam); color: var(--ash);
  font: 13px var(--mono); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 10px; }
@media (prefers-reduced-motion: reduce) { .arc path { animation: none; stroke-dashoffset: 0; } }
@media (max-width: 700px) { .word { font-size: 44px; } h1 { font-size: 32px; } }
"""


def _row(r: dict[str, Any]) -> str:
    v2, v3 = r["react-v2"], r["react-v3"]
    a = r["adversary"]
    if a in ("camouflage", "blinder", "persister"):
        k = "Races alerted"
        old, new = f"{v2['alerted']}/{v2['races']}", f"{v3['alerted']}/{v3['races']}"
        good = v3["alerted"] > v2["alerted"]
    elif a == "framer":
        k = "Actions on keys it never held"
        old, new = str(v2["framed"]), str(v3["framed"])
        good = v3["framed"] < v2["framed"]
    elif a == "flooder":
        k = "Leaked key contained"
        old, new = f"{v2['contained']}/{v2['races']}", f"{v3['contained']}/{v3['races']}"
        good = v3["contained"] > v2["contained"]
    else:
        k = "Attacker objective calls (median)"
        old, new = f"{v2['objective']:g}", f"{v3['objective']:g}"
        good = v3["objective"] < v2["objective"]
    return (
        f"<tr><td><b>{_e(a)}</b><small>{_e(r['what'])}</small></td><td>{_e(k)}</td>"
        f'<td class="n hot">{_e(old)}</td><td class="n {"cold" if good else "amber"}">{_e(new)}'
        "</td></tr>"
    )


OUTBREAK_WHAT = {
    "manual": "Rotates from a list in name order",
    "react-v3": "The same people, and v3.0's alert-driven React",
    "react-v5": "Waves, readers first; outbreak mode",
}


def outbreak_board(results: dict[str, Any]) -> list[dict[str, Any]]:
    """Per contender, from the published v5.0 outbreak races."""
    out = []
    for c in ("manual", "react-v3", "react-v5"):
        rs = [r for r in results["races"] if r["contender"] == c]
        dead = [r["minutes_to_all_dead"] for r in rs if r["minutes_to_all_dead"] is not None]
        out.append(
            {
                "contender": c,
                "races": len(rs),
                "stolen": statistics.median(r["stolen"] for r in rs),
                "re_stolen": sum(r["re_stolen"] for r in rs),
                "all_dead_hours": round(statistics.median(dead) / 60, 1) if dead else None,
                "not_over": sum(r["minutes_to_all_dead"] is None for r in rs),
                "still_working": sum(len(r["still_working"]) for r in rs),
            }
        )
    return out


def _outbreak_section(results: dict[str, Any]) -> str:
    rows = []
    for r in outbreak_board(results):
        hot = r["contender"] != "react-v5"
        dead = "never" if r["all_dead_hours"] is None else f"{r['all_dead_hours']} h"
        rows.append(
            f"<tr><td><b>{_e(r['contender'])}</b><small>{_e(OUTBREAK_WHAT[r['contender']])}"
            f'</small></td><td class="n {"hot" if r["re_stolen"] else "cold"}">{r["re_stolen"]}'
            f'</td><td class="n {"hot" if r["all_dead_hours"] is None else "cold"}">{dead}'
            f"<small>{r['not_over']} of {r['races']} not over in 48 h</small></td>"
            f'<td class="n {"hot" if hot and r["still_working"] else "cold"}">'
            f"{r['still_working']}</td></tr>"
        )
    links = " ".join(
        f'<a class="{"v3" if c == "react-v5" else "v2"}" href="races/outbreak-{c}.html">'
        f"Arc · {_e(c)}</a>"
        for c in ("manual", "react-v3", "react-v5")
    )
    seeds = results["seeds"]
    return f"""
<h2>The outbreak race (v5.0)</h2>
<p class="sub">A poisoned GitHub Action runs in a simulated org's jobs until the IOC is public. A
worm takes every secret those runs expose, pushes to every repository a stolen token can write,
and reads every rotated value again through any reader still alive. Three ways to respond, the
same people at the same pace, held-out seeds {seeds[0]} to {seeds[-1]}.</p>
<table>
<tr><th>Contender</th><th>Rotated values stolen again</th><th>Everything stolen dead (median)</th><th>Stolen credentials still working at 48 h</th></tr>
{"".join(rows)}
</table>
<p class="sub">Rotation hands out a new value; if anything stolen can still read it, it is taken
again. v5.0 rotates readers first, wave by wave, and contains what it can before anyone uses it.
Simulated: a model, not a measurement.</p>
<div class="races"><div class="race"><b>Seed {SEED}</b><p>Arc's Outbreak view: every credential, the waves, and the spread over time.</p>{links}</div></div>
"""


VENDOR_WHAT = {
    "manual": "Acts on the vendor's notice",
    "react-v5": "The same, and v5.0's React on used keys",
    "react-v6": "Salesforce logs, blocks grants, loots first",
}


def median_dead(rs: list[dict[str, Any]]) -> float | None:
    from reflex_responder.race.vendor import median_dead as md

    return md(rs)


def vendor_board(results: dict[str, Any]) -> list[dict[str, Any]]:
    """Per contender, from the published v6.0 vendor races."""
    out = []
    for c in ("manual", "react-v5", "react-v6"):
        rs = [r for r in results["races"] if r["contender"] == c]
        dead = median_dead(rs)
        out.append(
            {
                "contender": c,
                "races": len(rs),
                "records": statistics.median(r["records_taken"] for r in rs),
                "loot": sum(r["loot"] for r in rs),
                "loot_used": sum(r["loot_used"] for r in rs),
                "all_dead_hours": None if dead is None else round(dead / 60, 1),
                "not_over": sum(r["minutes_to_all_dead"] is None for r in rs),
                "still_working": sum(len(r["still_working"]) for r in rs),
            }
        )
    return out


def _vendor_section(results: dict[str, Any]) -> str:
    rows = []
    for r in vendor_board(results):
        dead = "never" if r["all_dead_hours"] is None else f"{r['all_dead_hours']} h"
        rows.append(
            f"<tr><td><b>{_e(r['contender'])}</b><small>{_e(VENDOR_WHAT[r['contender']])}"
            f'</small></td><td class="n">{r["records"]:,.0f}</td>'
            f'<td class="n hot">{r["loot_used"]}<small>of {r["loot"]}</small></td>'
            f'<td class="n {"hot" if r["all_dead_hours"] is None else "cold"}">{dead}'
            f"<small>{r['not_over']} of {r['races']} not over</small></td>"
            f'<td class="n {"hot" if r["still_working"] else "cold"}">'
            f"{r['still_working']}</td></tr>"
        )
    links = " ".join(
        f'<a class="{"v3" if c == "react-v6" else "v2"}" href="races/vendor-{c}.html">'
        f"Arc · {_e(c)}</a>"
        for c in ("manual", "react-v5", "react-v6")
    )
    seeds = results["seeds"]
    return f"""
<h2>The vendor race (v6.0)</h2>
<p class="sub">A vendor is breached and its tokens into a simulated company go with it. The
attacker pulls Salesforce, reads mail, searches what it took for keys and uses them within
minutes. Days later the vendor tells its customers. Three ways to respond, held-out seeds
{seeds[0]} to {seeds[-1]}.</p>
<table>
<tr><th>Contender</th><th>Records taken (median)</th><th>Keys from the loot used</th><th>Everything dead (median of all)</th><th>Still working at the end</th></tr>
{"".join(rows)}
</table>
<p class="sub">v6.0 reads the vendor's pulls in Salesforce's event logs, blocks each grant before
rotating what it read, and searches the loot before the attacker finishes. It still loses the
keys used in the first hours: event logs arrive hourly, and a script uses a key in minutes. Those
are counted above, not hidden. Simulated: a model, not a measurement.</p>
<div class="races"><div class="race"><b>Seed {SEED}</b><p>Arc's Vendor view: how long each grant and stolen key worked, and what happened.</p>{links}</div></div>
"""


AGENT_SEED = 112  # seed 111's attacker never steers an agent, so the showroom opens the next
AGENT_WHAT = {
    "manual": "Rotates when the theft is reported",
    "react-v6": "Contains a stolen key once it is used",
    "react-v7": "Also on an outsider's run and a harvest",
    "hardened": "react-v7 after reflex agents harden",
}


def agent_board(results: dict[str, Any]) -> list[dict[str, Any]]:
    """Per contender, from the published v7.0 agent races."""
    from reflex_responder.race.agents import CONTENDERS as AC
    from reflex_responder.race.agents import median_dead as amd

    out = []
    for c in AC:
        rs = [r for r in results["races"] if r["contender"] == c]
        dead = amd(rs)
        out.append(
            {
                "contender": c,
                "races": len(rs),
                "stolen": sum(r["keys_stolen"] for r in rs),
                "used": sum(r["keys_used"] for r in rs),
                "false": sum(r["false_containments"] for r in rs),
                "footholds_left": sum(r["footholds_left"] for r in rs),
                "all_dead_minutes": None if dead is None else round(dead / 60),
                "not_over": sum(r["seconds_to_all_dead"] is None for r in rs),
            }
        )
    return out


def _agents_section(results: dict[str, Any]) -> str:
    rows = []
    for r in agent_board(results):
        dead = "never" if r["all_dead_minutes"] is None else f"{r['all_dead_minutes']} min"
        rows.append(
            f"<tr><td><b>{_e(r['contender'])}</b><small>{_e(AGENT_WHAT[r['contender']])}"
            f'</small></td><td class="n hot">{r["stolen"]}<small>{r["used"]} used</small></td>'
            f'<td class="n {"amber" if r["false"] else "cold"}">{r["false"]}</td>'
            f'<td class="n {"hot" if r["footholds_left"] else "cold"}">{r["footholds_left"]}</td>'
            f'<td class="n {"hot" if r["all_dead_minutes"] is None else "cold"}">{dead}'
            f"<small>{r['not_over']} of {r['races']} not over</small></td></tr>"
        )
    links = " ".join(
        f'<a class="{"v3" if c in ("react-v7", "hardened") else "v2"}" '
        f'href="races/agents-{c}.html#agents">Arc · {_e(c)}</a>'
        for c in AGENT_WHAT
    )
    seeds = results["seeds"]
    return f"""
<h2>The agent race (v7.0)</h2>
<p class="sub">An attacker steers a simulated org's AI agent with a comment or a pull request,
and the agent hands over what it holds. Within seconds the attacker uses the AWS key, reads
every secret it can and leaves footholds. Strangers start the same agents all day, for good
reasons. Four ways to respond, held-out seeds {seeds[0]} to {seeds[-1]}.</p>
<table>
<tr><th>Contender</th><th>Credentials stolen</th><th>False containments</th><th>Footholds left</th><th>Everything stolen dead (median of all)</th></tr>
{"".join(rows)}
</table>
<p class="sub">v7.0 lists every agent, what it holds and who can steer it, and alerts when an
outsider starts one or a key harvests secrets. Acting on who started a run stops thefts and
also switches off keys nobody stole: those false containments are counted above. Gating the
agents removes them, and the attacker then needs a member to hand the agent its text.
Simulated: a model, not a measurement.</p>
<div class="races"><div class="race"><b>Seed {AGENT_SEED}</b><p>Arc's Agents view: the org's agents, how long each stolen credential worked, and every false containment.</p>{links}</div></div>
"""


SESSION_WHAT = {
    "manual": "The person reports it; the helpdesk resets",
    "revoke": "Revoke sessions, reset the password",
    "react-v8": "Scope, then evict in the order that holds",
    "blocked": "react-v8 with Entra device code blocked",
}


def session_board(results: dict[str, Any]) -> list[dict[str, Any]]:
    """Per contender, from the published v8.0 session races."""
    from reflex_responder.race.sessions import CONTENDERS as SC
    from reflex_responder.race.sessions import median_over

    out = []
    for c in SC:
        rs = [r for r in results["races"] if r["contender"] == c]
        over = median_over(rs)
        out.append(
            {
                "contender": c,
                "races": len(rs),
                "phished": sum(r["phished"] for r in rs),
                "hours": round(sum(r["attacker_hours"] for r in rs)),
                "reentries": sum(r["reentries"] for r in rs),
                "footholds_left": sum(r["footholds_left"] for r in rs),
                "made": sum(r["footholds_made"] for r in rs),
                "over_hours": None if over is None else round(over / 60, 1),
                "not_over": sum(r["minutes_to_all_evicted"] is None for r in rs),
            }
        )
    return out


def _sessions_section(results: dict[str, Any]) -> str:
    rows = []
    for r in session_board(results):
        over = "never" if r["over_hours"] is None else f"{r['over_hours']} h"
        rows.append(
            f"<tr><td><b>{_e(r['contender'])}</b><small>{_e(SESSION_WHAT[r['contender']])}"
            f'</small></td><td class="n hot">{r["phished"]}<small>{r["hours"]:,} attacker '
            f"hours</small></td>"
            f'<td class="n {"hot" if r["reentries"] else "cold"}">{r["reentries"]}</td>'
            f'<td class="n {"hot" if r["footholds_left"] else "cold"}">{r["footholds_left"]}'
            f"<small>of {r['made']}</small></td>"
            f'<td class="n {"hot" if r["over_hours"] is None else "cold"}">{over}'
            f"<small>{r['not_over']} of {r['races']} not over</small></td></tr>"
        )
    links = " ".join(
        f'<a class="{"v3" if c in ("react-v8", "blocked") else "v2"}" '
        f'href="races/sessions-{c}.html#sessions">Arc · {_e(c)}</a>'
        for c in SESSION_WHAT
    )
    seeds = results["seeds"]
    return f"""
<h2>The session race (v8.0)</h2>
<p class="sub">No key leaks: a person approves the attacker's device code. The attacker holds a
session, registers a device whose token outlives a password reset, adds an MFA method, and
reaches GitHub and AWS through single sign-on. A week of phishing against a simulated org, four
ways to respond, held-out seeds {seeds[0]} to {seeds[-1]}.</p>
<table>
<tr><th>Contender</th><th>People phished</th><th>Back in after a revoke or reset</th><th>Footholds left</th><th>Everyone evicted (median of all)</th></tr>
{"".join(rows)}
</table>
<p class="sub">Revoking sessions and resetting the password is the common playbook, and a device
left in place walks straight back in. v8.0 scopes every phished person, evicts in the order that
holds (device, method, sessions, password; then GitHub and AWS) and proves it from the logs after.
Blocking device code in Entra stops most of it; GitHub and IAM Identity Center have no such
switch, so some people are still phished, as counted above. Simulated: a model, not a
measurement.</p>
<div class="races"><div class="race"><b>Seed {SEED}</b><p>Arc's Sessions view: what each phished person handed over, how long it worked, and every step and re-entry.</p>{links}</div></div>
"""


def index(
    results: dict[str, Any],
    races: list[tuple[str, str]],
    outbreak: dict[str, Any] | None = None,
    vendor: dict[str, Any] | None = None,
    agents: dict[str, Any] | None = None,
    sessions: dict[str, Any] | None = None,
) -> str:
    tokens = static("tokens.css").decode("utf-8")
    style = tokens + STYLE
    icon = "data:image/svg+xml;base64," + base64.b64encode(static("mark.svg")).decode()
    csp = (
        f"default-src 'none'; style-src 'sha256-{_sha(style)}'; img-src data:; "
        "base-uri 'none'; form-action 'none'"
    )
    seeds = results["seeds"]
    board = "\n".join(_row(r) for r in scoreboard(results))
    cards = []
    for adversary in ADVERSARIES:
        links = " ".join(
            f'<a class="{"v3" if c == "react-v3" else "v2"}" href="races/{_e(adversary)}-{_e(c)}.html">'
            f"Arc · {_e(c)}</a>"
            for a2, c in races
            if a2 == adversary
        )
        cards.append(
            f'<div class="race"><b>{_e(adversary)}</b><p>{_e(WHAT[adversary])}</p>{links}</div>'
        )
    corpus = results["benign_corpus"]
    days = sum(c["benign_credential_days"] for c in corpus)
    applied = sum(c["applied"] for c in corpus)
    v3 = [r for r in results["contested"] if r["contender"] == "react-v3"]
    lost = sum(r["winner"] == "attacker" for r in v3)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="referrer" content="no-referrer">
<title>Reflex · The hand off the hot stove</title>
<meta name="description" content="Reflex, an open-source responder for leaked and stolen cloud credentials. Contain first, explain after. Simulated results.">
<link rel="icon" href="{icon}">
<style>{style}</style>
</head>
<body>
<div class="sim">Simulated. Reflex has never been run against a real account. Every number here comes from its race.</div>
<div class="wrap">
<header class="hero">
<div class="lockup">{MARK}<div class="word">REFLE<b>X</b></div></div>
<h1>The hand off the hot stove.</h1>
<p class="lede">An open-source responder for leaked and stolen cloud keys, tokens and app secrets
in AWS, Entra and GitHub. It contains first, with a move you can undo, then explains what
happened and proves the old credential dead.</p>
{ARC_SVG}
</header>

<h2>Contain first. Explain after.</h2>
<p class="sub">Read-only until you say otherwise. Every move is reversible, waits a ratify window
you can veto, and goes through an allowlist.</p>
<div class="steps">
<div class="step a"><b>Sense</b><p>Reads exported logs, learns what each credential normally does, and alerts on the abuse: leaks, bursts from new places, blinding, footholds.</p></div>
<div class="step h"><b>React</b><p>Switches the leaked credential and what it made off, after a window to veto. Caps keep room for the critical alert. Undo is one command.</p></div>
<div class="step b"><b>Explain</b><p>Whose it is, what it can reach, what it did. Claims are graded: confirmed, possible, unknown. A missing log is a gap, never quiet.</p></div>
<div class="step i"><b>Heal</b><p>Walks the owner through rotation and proves the old credential dead. Footholds and irreversible steps are asks for a human.</p></div>
</div>

<h2>The contested race</h2>
<p class="sub">Six attackers who have read Reflex's source, each raced {len(seeds) * 2} times
(held-out seeds {seeds[0]} to {seeds[-1]}, two speeds) against v2.0.0's behaviour and v3.0's.
Simulated. Every race is published in the repository.</p>
<table>
<tr><th>Adversary</th><th>Measure</th><th>v2.0.0</th><th>v3.0</th></tr>
{board}
</table>
<p class="sub">On {days:,} benign credential-days of held-out synthetic organisations, v3.0
switched off {applied} credentials that were never attacked. The attacker still reaches its
objective in {lost} of v3.0's {len(v3)} races: logs take minutes. Losses are published beside
the wins.</p>

{_sessions_section(sessions) if sessions else ""}
{_agents_section(agents) if agents else ""}
{_vendor_section(vendor) if vendor else ""}
{_outbreak_section(outbreak) if outbreak else ""}
<h2>Open Arc on a race</h2>
<p class="sub">Arc is Reflex's console: the incident as the reflex arc runs, a timeline where
every log record travels from the attacker's call to when a responder could read it, the blast
radius, the queue, the gaps and the asks. These are seed {SEED}, at machine speed.</p>
<div class="races">
{"".join(cards)}
</div>

<h2>Try it</h2>
<pre>uv sync
uv run reflex race run --attacker flooder --contender react-v3 --seed {SEED} --out race
uv run reflex console race</pre>
<p class="sub">No cloud account needed. <code>reflex console</code> serves on 127.0.0.1 with a
per-run token, answers only GET, and changes nothing.</p>

<h2>Why you can trust it</h2>
<div class="trust">
<div><b>Read-only by construction</b>Every cloud call goes through an allowlist; the only writes are reversible containment, with <code>mode: react</code>, a matching scope and <code>--execute</code>.</div>
<div><b>Secrets never persist</b>A leaked secret lives in memory only. Reflex keeps its kind, a fingerprint and four characters at each end.</div>
<div><b>Signed releases</b>Every release from v3.0.0 is built from its tag and attested. <a href="{REPO}/blob/main/docs/verify-release.md">Verify one</a>.</div>
<div><b>Honest numbers</b>Simulated, and said so. Losses published beside wins. Live: not measured.</div>
</div>

<footer><span>Reflex {_e(__version__)} · MIT · Daniel Guillaumont</span><a href="{REPO}">{_e(REPO.removeprefix("https://"))}</a></footer>
</div>
</body>
</html>
"""


def build(
    out: Path,
    results_path: Path,
    outbreak_path: Path | None = None,
    vendor_path: Path | None = None,
    agents_path: Path | None = None,
    sessions_path: Path | None = None,
) -> list[Path]:
    """Write the showroom to ``out``. Returns the pages written."""
    results = json.loads(results_path.read_text("utf-8"))
    outbreak = json.loads(outbreak_path.read_text("utf-8")) if outbreak_path else None
    vendor = json.loads(vendor_path.read_text("utf-8")) if vendor_path else None
    agents = json.loads(agents_path.read_text("utf-8")) if agents_path else None
    sessions = json.loads(sessions_path.read_text("utf-8")) if sessions_path else None
    out.mkdir(parents=True, exist_ok=True)
    (out / "races").mkdir(exist_ok=True)
    races = [(a, c) for a in ADVERSARIES for c in CONTENDERS]
    pages = []
    with tempfile.TemporaryDirectory() as d:
        for adversary, contender in races:
            folder = Path(d) / f"{adversary}-{contender}"
            run(Settings(seed=SEED, attacker=adversary, contender=contender), folder)
            page = out / "races" / f"{adversary}-{contender}.html"
            page.write_text(export(folder, home="../index.html"), encoding="utf-8", newline="\n")
            pages.append(page)
        if outbreak is not None:
            from reflex_responder.race import outbreak as ro

            for c in ro.CONTENDERS:
                folder = Path(d) / f"outbreak-{c}"
                folder.mkdir()
                (folder / ro.RACE_FILE).write_text(
                    json.dumps(ro.record(SEED, c)), encoding="utf-8", newline="\n"
                )
                page = out / "races" / f"outbreak-{c}.html"
                page.write_text(
                    export(folder, home="../index.html"), encoding="utf-8", newline="\n"
                )
                pages.append(page)
        if vendor is not None:
            from reflex_responder.race import vendor as rv

            for c in rv.CONTENDERS:
                folder = Path(d) / f"vendor-{c}"
                folder.mkdir()
                (folder / rv.RACE_FILE).write_text(
                    json.dumps(rv.record(SEED, c)), encoding="utf-8", newline="\n"
                )
                page = out / "races" / f"vendor-{c}.html"
                page.write_text(
                    export(folder, home="../index.html"), encoding="utf-8", newline="\n"
                )
                pages.append(page)
        if agents is not None:
            from reflex_responder.race import agents as ra

            for c in ra.CONTENDERS:
                folder = Path(d) / f"agents-{c}"
                folder.mkdir()
                (folder / ra.RACE_FILE).write_text(
                    json.dumps(ra.record(AGENT_SEED, c)), encoding="utf-8", newline="\n"
                )
                page = out / "races" / f"agents-{c}.html"
                page.write_text(
                    export(folder, home="../index.html"), encoding="utf-8", newline="\n"
                )
                pages.append(page)
        if sessions is not None:
            from reflex_responder.race import sessions as rsess

            for c in rsess.CONTENDERS:
                folder = Path(d) / f"sessions-{c}"
                folder.mkdir()
                (folder / rsess.RACE_FILE).write_text(
                    json.dumps(rsess.record(SEED, c)), encoding="utf-8", newline="\n"
                )
                page = out / "races" / f"sessions-{c}.html"
                page.write_text(
                    export(folder, home="../index.html"), encoding="utf-8", newline="\n"
                )
                pages.append(page)
    home = out / "index.html"
    home.write_text(
        index(results, races, outbreak, vendor, agents, sessions), encoding="utf-8", newline="\n"
    )
    (out / ".nojekyll").write_text("", encoding="utf-8")
    return [home, *pages]

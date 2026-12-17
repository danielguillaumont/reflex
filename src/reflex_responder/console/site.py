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
- v9.0: the trust race's scoreboard (from ``docs/results-v9.0.json``) and
  ``races/trust-<contender>.html``, Arc's Trust view on one trust race.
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


MARK = """<svg class="mark" viewBox="0 0 64 64" aria-hidden="true"><rect width="64" height="64" rx="14"
class="mbg"/><path class="mc" d="M9 37H22"/><path class="mh" d="M22 37L29 11"/>
<path class="mi" d="M29 11L36 50L41 37"/><path class="ma" d="M41 37H55"/></svg>"""

# The hero's picture: the mark's one nerve impulse at poster size, with the race's moments on it.
ARC = """<svg class="arc" viewBox="0 0 560 440" role="img"
aria-label="The reflex arc: the leak, first use, the alert, containment, proof it is dead">
<path class="a-calm" d="M20 300H210"/><path class="a-heat" d="M210 300L285 50"/>
<path class="a-ice" d="M285 50L370 400L420 300"/><path class="a-after" d="M420 300H540"/>
<circle cx="70" cy="300" r="11"/><circle cx="210" cy="300" r="11"/>
<circle cx="285" cy="50" r="11" class="c-amber"/><circle cx="370" cy="400" r="11" class="c-ice"/>
<circle cx="510" cy="300" r="11" class="c-ice"/>
<text x="70" y="342" text-anchor="middle">Leak</text>
<text x="196" y="262" text-anchor="end">First use</text>
<text x="306" y="44">Alert</text>
<text x="392" y="410">Contained</text>
<text x="540" y="342" text-anchor="end">Proven dead</text></svg>"""


# How it works: the same impulse, with Reflex's four stages on it.
FLOW = """<svg class="flow" viewBox="0 0 1000 150" role="img"
aria-label="The reflex arc: the attacker's call rises, Reflex brings it down">
<path class="f-calm" d="M10 110H230"/><path class="f-heat" d="M230 110L300 18"/>
<path class="f-ice" d="M300 18L372 140L420 110"/><path class="f-after" d="M420 110H990"/>
<circle cx="125" cy="110" r="9"/><circle cx="372" cy="140" r="9" class="c-ice"/>
<circle cx="625" cy="110" r="9" class="c-ice"/><circle cx="875" cy="110" r="9" class="c-ice"/>
</svg>"""

STYLE = """
:root { color-scheme: light dark;
  --ground: light-dark(#FFFFFF, #0E0C0B); --ink: light-dark(#15100C, #F2ECE6);
  --muted: light-dark(#5E554F, #B5AAA2); --rule: light-dark(#E7E1DB, #2D2622);
  --tint: light-dark(#F6F2EE, #17130F); --deep: #120A05; }
* { box-sizing: border-box; min-width: 0; }
html { scroll-padding-top: 24px; }
body { margin: 0; background: var(--ground); color: var(--ink); font: 17px/1.6 var(--body);
  overflow-x: clip; }
a { color: inherit; }
code, pre { font-family: var(--mono); }
code { overflow-wrap: anywhere; }
.band { padding: clamp(48px, 7vw, 104px) max(5vw, 16px); }
.in { max-width: 1240px; margin: 0 auto; }
.sim { background: var(--amber); color: var(--deep); text-align: center; padding: 8px 16px;
  font: 600 13px/1.4 var(--body); }
h1, h2, h3, .word, .big { font-family: var(--display); font-weight: 700; }
h2 { font-size: clamp(30px, 4.2vw, 50px); line-height: 1.05; margin: 0 0 14px; max-width: 22ch; }
h3 { font-size: 23px; line-height: 1.15; margin: 0 0 6px; }
.sub { color: var(--muted); margin: 0 0 28px; max-width: 68ch; }

/* The hero: a heat field. The attacker's time is hot; Reflex's move is ice. */
.hero { position: relative; overflow: hidden; background: var(--heat); color: var(--deep);
  padding-top: 22px; }
.hero a { color: var(--deep); }
.top { display: grid; grid-template-columns: minmax(0, 1.25fr) minmax(0, 1fr); gap: 40px;
  align-items: center; margin-bottom: 8px; }
.arc { width: 100%; height: auto; display: block; }
.arc path { fill: none; stroke-width: 16; stroke-linecap: round; stroke-linejoin: round;
  stroke-dasharray: 700; animation: draw 1.6s ease-out both; }
.a-calm { stroke: var(--deep); stroke-opacity: .35; } .a-heat { stroke: var(--deep); animation-delay: .3s !important; }
.a-ice { stroke: var(--ice); animation-delay: .6s !important; }
.a-after { stroke: var(--ice); stroke-opacity: .75; animation-delay: .9s !important; }
.arc circle { fill: var(--deep); stroke: var(--heat); stroke-width: 5; }
.arc circle.c-amber { fill: var(--amber); } .arc circle.c-ice { fill: var(--ice); }
.arc text { fill: var(--deep); font: 700 19px var(--body); }
@keyframes draw { from { stroke-dashoffset: 700; } }
.hero .in { position: relative; }
nav { display: flex; align-items: center; justify-content: space-between; gap: 18px;
  flex-wrap: wrap; margin-bottom: clamp(40px, 7vw, 96px); }
.lockup { display: flex; align-items: center; gap: 12px; text-decoration: none; }
.mark { width: 44px; height: 44px; flex: none; }
.mark path { fill: none; stroke-width: 4.5; stroke-linecap: round; stroke-linejoin: round; }
.mbg { fill: var(--deep); } .mc { stroke: var(--bone); } .mh { stroke: var(--heat); }
.mi { stroke: var(--ice); } .ma { stroke: var(--bone); stroke-opacity: .45; }
.word { font-size: 30px; letter-spacing: .12em; line-height: 1; }
nav ul { display: flex; flex-wrap: wrap; gap: 6px 22px; list-style: none; margin: 0; padding: 0;
  font-weight: 600; font-size: 15.5px; }
nav ul a { text-decoration: none; border-bottom: 2px solid transparent; }
nav ul a:hover, nav ul a:focus-visible { border-bottom-color: var(--deep); }
.hero h1 { font-size: clamp(40px, 6vw, 80px); line-height: .98; margin: 0 0 22px;
  max-width: 15ch; letter-spacing: -.01em; }
.lede { font-size: clamp(18px, 1.6vw, 21px); max-width: 60ch; margin: 0 0 32px; }
.cta { display: flex; flex-wrap: wrap; gap: 12px; margin: 0; }
.btn { display: inline-flex; align-items: center; min-height: 48px; padding: 0 22px;
  border-radius: 999px; font-weight: 700; text-decoration: none; border: 2px solid var(--deep); }
.btn.solid { background: var(--deep); color: var(--bone) !important; }
.btn:hover, .btn:focus-visible { outline: 3px solid var(--deep); outline-offset: 3px; }

/* The finding, drawn: how long the attacker kept working access. */
.duel { background: var(--deep); color: var(--bone); border-radius: 22px;
  padding: clamp(20px, 3vw, 34px); margin-top: clamp(32px, 4vw, 56px); }
.duel-head { display: flex; justify-content: space-between; gap: 12px; flex-wrap: wrap;
  margin-bottom: 18px; color: var(--ash); font-size: 14.5px; }
.duel-head b { color: var(--bone); font-size: 16px; }
.row { display: grid; grid-template-columns: minmax(0, 11em) minmax(0, 1fr); gap: 8px 18px;
  align-items: center; margin: 12px 0; }
.who { font-weight: 700; line-height: 1.25; }
.who small { display: block; font-weight: 400; color: var(--ash); font-size: 13.5px; }
.track { position: relative; height: 44px; border-radius: 10px; background: #2A221D; }
.track.cold { background: var(--ice); }
.bar { position: absolute; inset: 0 auto 0 0; border-radius: 10px; background: var(--heat);
  display: flex; align-items: center; justify-content: flex-end; padding: 0 12px;
  color: var(--deep); font: 700 17px/1 var(--display); white-space: nowrap; }
.bar.short { justify-content: flex-start; overflow: visible; }
.bar.short span { position: absolute; left: calc(100% + 10px); color: var(--deep); }
.ticks { display: grid; grid-template-columns: minmax(0, 11em) minmax(0, 1fr); gap: 18px;
  color: var(--ash); font: 12.5px var(--mono); }
.ticks div { display: flex; justify-content: space-between; }
.duel p { margin: 16px 0 0; color: var(--ash); font-size: 14.5px; max-width: 75ch; }

/* Ruled figures. */
.figs { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
  border-top: 2px solid var(--ink); }
.figs div { padding: 22px 22px 6px 0; }
.big { display: block; font-size: clamp(46px, 6vw, 76px); line-height: 1; margin-bottom: 8px; }
.figs p { margin: 0; color: var(--muted); font-size: 15.5px; max-width: 32ch; }
.figs b { color: var(--ink); }

/* How it works. */
.tint { background: var(--tint); }
.after { margin-top: 20px !important; }
.btn.ink { background: var(--ink); border-color: var(--ink); color: var(--ground) !important; }
.flow { width: 100%; height: auto; display: block; margin: 8px 0 10px; }
.flow path { fill: none; stroke-width: 7; stroke-linecap: round; stroke-linejoin: round; }
.f-calm { stroke: var(--ink); stroke-opacity: .3; } .f-heat { stroke: var(--heat); }
.f-ice, .f-after { stroke: var(--ice); } .f-after { stroke-opacity: .7; }
.flow circle { fill: var(--amber); stroke: var(--ground); stroke-width: 4; }
.flow circle.c-ice { fill: var(--ice); }
.stages { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 26px; }
.stages p { margin: 0 0 10px; color: var(--muted); font-size: 15.5px; }
.stages code { font-size: 13px; color: var(--ink); background: var(--tint); padding: 3px 7px;
  border-radius: 6px; }

/* Every way a credential gets out. */
.plays { display: grid; grid-template-columns: repeat(auto-fit, minmax(330px, 1fr));
  gap: 0 48px; border-top: 1px solid var(--rule); }
.play { padding: 22px 0; border-bottom: 1px solid var(--rule); display: grid;
  grid-template-columns: 3.4em minmax(0, 1fr); gap: 0 16px; }
.play .v { font: 700 15px/1.9 var(--display); color: var(--muted); }
.play p { margin: 0 0 10px; color: var(--muted); font-size: 15.5px; }
.play code { font-size: 13px; background: var(--tint); padding: 3px 7px; border-radius: 6px; }

/* Measured in public: the races, on Arc's own night ground. */
.proof { background: var(--char); color: var(--bone); }
.proof .sub { color: var(--ash); }
.proof h2 { margin-top: 0; }
.proof section { margin-top: clamp(56px, 7vw, 88px); }
.proof section > h2 { font-size: clamp(26px, 3vw, 36px); }
.wide { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 15px; }
th, td { text-align: left; padding: 13px 14px 13px 0; border-top: 1px solid var(--seam);
  vertical-align: top; }
th { color: var(--ash); font-weight: 600; font-size: 13px; border-top: 0; }
td.n { font: 700 21px/1.1 var(--display); white-space: nowrap; }
td small { display: block; color: var(--ash); font: 12.5px/1.5 var(--mono); }
.hot { color: var(--heat); } .cold { color: var(--ice); } .amber { color: var(--amber); }
.races { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 300px), 1fr));
  gap: 14px; margin-top: 20px; }
.races .race { border: 1px solid var(--seam); border-radius: 16px; padding: 18px; }
.races .race b { font: 700 21px/1.2 var(--display); }
.races .race p { color: var(--ash); margin: 4px 0 14px; font-size: 14.5px; }
.races a { display: inline-flex; align-items: center; min-height: 40px;
  margin: 0 8px 8px 0; padding: 0 14px; border-radius: 999px; text-decoration: none;
  font: 600 13.5px var(--mono); border: 1px solid var(--seam); color: var(--bone); }
.races a.v3 { background: var(--ice); border-color: var(--ice); color: var(--deep); }
.races a:hover, .races a:focus-visible { border-color: var(--bone); }

/* Why you can trust it: Reflex's colour. */
.trust { background: var(--ice); color: var(--deep); }
.trust .sub { color: #1F3540; }
.trust a { color: var(--deep); font-weight: 700; }
.points { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
  gap: 30px 40px; }
.points h3 { font-size: 25px; }
.points p { margin: 0; font-size: 16px; }
.points code { white-space: nowrap; font-size: 13.5px; background: rgba(18,10,5,.09); padding: 2px 6px;
  border-radius: 6px; }

.try { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 420px), 1fr));
  gap: 36px; align-items: start; }
pre { background: var(--deep); color: var(--bone); border-radius: 16px; padding: 20px 22px;
  overflow-x: auto; font-size: 14px; line-height: 1.8; margin: 0; }
pre .c { color: var(--ash); }
footer { border-top: 1px solid var(--rule); padding: 26px max(5vw, 16px) 40px; color: var(--muted);
  font-size: 14.5px; }
footer .in { display: flex; justify-content: space-between; flex-wrap: wrap; gap: 12px; }

@media (max-width: 760px) {
  .stages { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .top { grid-template-columns: minmax(0, 1fr); }
  .arc { max-width: 420px; }
  .row, .ticks { grid-template-columns: minmax(0, 1fr); gap: 6px; }
  .ticks span.pad { display: none; }
  nav ul { font-size: 15px; gap: 4px 16px; }
}
@media (prefers-reduced-motion: reduce) { .arc path { animation: none; } }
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


TRUST_WHAT = {
    "manual": "Rotate the GitHub token and stored keys",
    "revoke": "Revoke the role's sessions; the trust stays",
    "react-v9": "Narrow the trust, then revoke, then review",
    "narrowed": "react-v9, every trust checked beforehand",
}
TRUST_ATTACKER = "squat"  # seed 111's squatter reaches three roles and leaves a foothold


def trust_board(results: dict[str, Any]) -> list[dict[str, Any]]:
    """Per contender, from the published v9.0 trust races."""
    from reflex_responder.race.trust import CONTENDERS as TC
    from reflex_responder.race.trust import median_closed

    out = []
    for c in TC:
        rs = [r for r in results["races"] if r["contender"] == c]
        closed = median_closed(rs)
        out.append(
            {
                "contender": c,
                "races": len(rs),
                "reached": sum(r["roles_reached"] for r in rs),
                "hours": round(sum(r["attacker_hours"] for r in rs)),
                "after_revoke": sum(r["mints_after_revoke"] for r in rs),
                "footholds_left": sum(r["footholds_left"] for r in rs),
                "made": sum(r["footholds_made"] for r in rs),
                "refused": sum(r["deploys_refused"] for r in rs),
                "closed_hours": None if closed is None else round(closed / 60, 1),
                "not_closed": sum(r["minutes_to_closed"] is None for r in rs),
            }
        )
    return out


def _trust_section(results: dict[str, Any]) -> str:
    rows = []
    for r in trust_board(results):
        closed = "never" if r["closed_hours"] is None else f"{r['closed_hours']} h"
        rows.append(
            f"<tr><td><b>{_e(r['contender'])}</b><small>{_e(TRUST_WHAT[r['contender']])}"
            f'</small></td><td class="n {"hot" if r["reached"] else "cold"}">{r["reached"]}'
            f"<small>{r['hours']:,} attacker hours</small></td>"
            f'<td class="n {"hot" if r["after_revoke"] else "cold"}">{r["after_revoke"]:,}</td>'
            f'<td class="n {"hot" if r["footholds_left"] else "cold"}">{r["footholds_left"]}'
            f"<small>of {r['made']}</small></td>"
            f'<td class="n {"amber" if r["refused"] else "cold"}">{r["refused"]}</td>'
            f'<td class="n {"hot" if r["closed_hours"] is None else "cold"}">{closed}'
            f"<small>{r['not_closed']} of {r['races']} not closed</small></td></tr>"
        )
    links = " ".join(
        f'<a class="{"v3" if c in ("react-v9", "narrowed") else "v2"}" '
        f'href="races/trust-{c}.html#trust">Arc · {_e(c)}</a>'
        for c in TRUST_WHAT
    )
    seeds = results["seeds"]
    return f"""
<h2>The trust race (v9.0)</h2>
<p class="sub">No key at all: the deploy trusts GitHub. A stolen GitHub token runs a workflow on a
new branch, a token read out of a pull request run is traded from elsewhere, or someone registers
the org's old name and mints into every role that still trusts it. Three days, three attackers,
four ways to respond, held-out seeds {seeds[0]} to {seeds[-1]}.</p>
<table>
<tr><th>Contender</th><th>Roles reached</th><th>Mints after a revoke</th><th>Footholds left</th><th>Own deploys refused</th><th>Closed (median of all)</th></tr>
{"".join(rows)}
</table>
<p class="sub">Revoking the role's sessions while the trust stays open is minted around within the
hour, as counted above. v9.0 maps what each role accepts, raises on a subject the role never saw
or a token traded off the runners, and closes in the order that holds: narrow the trust, then
revoke, then review what those sessions made. The cost is counted too: a narrowed trust refuses
the org's own new branches until a person adds them. Simulated: a model, not a measurement.</p>
<div class="races"><div class="race"><b>Seed {SEED}, {TRUST_ATTACKER}</b><p>Arc's Trust view: each role's reach, when the attacker had it, every revoke and the narrowing.</p>{links}</div></div>
"""


def first_race(results: dict[str, Any]) -> dict[str, Any]:
    """The hero's numbers, from the published v1.0 race: how long the attacker kept working
    access unopposed and against Reflex (the principal-containing policy), and when it got
    what it came for."""

    def med(contender: str, key: str) -> tuple[float, int] | None:
        vals = [
            r[key] for r in results["matrix"] if r["contender"] == contender and r[key] is not None
        ]
        return (statistics.median(vals), len(vals)) if vals else None

    races = sum(r["contender"] == "react-principal" for r in results["matrix"])
    seeds = results["seeds"]
    return {
        "races": races,
        "seeds": (seeds[0], seeds[-1]),
        "horizon": med("unopposed", "seconds_exposed"),
        "exposed": med("react-principal", "seconds_exposed"),
        "alert": med("react-principal", "seconds_to_alert"),
        "objective": med("react-principal", "seconds_to_objective"),
    }


def _clock(seconds: float) -> str:
    s = round(seconds)
    if s < 120:
        return f"{s} s"
    m = round(s / 60)
    return f"{m} min" if m < 120 else f"{m // 60} h" + (f" {m % 60:02d} min" if m % 60 else "")


def duel_css(first: dict[str, Any] | None) -> str:
    if first is None or not (first["horizon"] and first["exposed"]):
        return ""
    pct = max(2.0, 100 * first["exposed"][0] / first["horizon"][0])
    return f".bar.full {{ width: 100%; }} .bar.short {{ width: {pct:.1f}%; }}\n"


def _duel(first: dict[str, Any] | None) -> str:
    """The finding, drawn: one bar for an attacker unopposed, one against Reflex."""
    if first is None or not (first["horizon"] and first["exposed"]):
        return ""
    horizon, exposed = first["horizon"][0], first["exposed"][0]
    alert = first["alert"]
    objective = first["objective"]
    hours = round(horizon / 3600)
    ticks = "".join(f"<span>{h} h</span>" for h in range(hours + 1))
    note = (
        f"Median of {first['races']} simulated races per row, held-out seeds "
        f"{first['seeds'][0]} to {first['seeds'][1]}, eight attackers at two speeds."
    )
    if alert:
        note += f" Reflex alerted in a median {_clock(alert[0])} ({alert[1]} of {first['races']})."
    if objective:
        note += (
            f" In both rows the attacker still got what it came for in a median "
            f"{_clock(objective[0])}: Reflex shortens the hours, not the first minute."
        )
    return f"""<div class="duel" role="figure" aria-label="How long a stolen key kept working">
<div class="duel-head"><b>How long the attacker kept working access</b><span>Simulated · the v1.0 race</span></div>
<div class="row"><div class="who">Nobody responds<small>the whole race</small></div>
<div class="track"><div class="bar full">{_e(_clock(horizon))}</div></div></div>
<div class="row"><div class="who">Reflex<small>contains, then you decide</small></div>
<div class="track cold"><div class="bar short"><span>{_e(_clock(exposed))}</span></div></div></div>
<div class="ticks"><span class="pad"></span><div>{ticks}</div></div>
<p>{_e(note)}</p>
</div>"""


PLAYS = [
    (
        "v0.1",
        "A key leaks",
        "Whose it is, what it can reach, what it did since, and every key and identity it made.",
        "reflex explain --aws-key-id AKIA…",
    ),
    (
        "v0.2",
        "Someone is using it",
        "Reads the logs you already export. Learns each key's normal, alerts on the abuse.",
        "reflex sense trail.json",
    ),
    (
        "v0.4",
        "It has to stop now",
        "Switches the key and what it made off, reversibly, after a window you can veto.",
        "reflex react --apply-due --execute",
    ),
    (
        "v5.0",
        "A worm takes every secret",
        "Finds everything a poisoned action exposed and rotates readers first, so nothing is "
        "stolen twice.",
        "reflex outbreak plan",
    ),
    (
        "v6.0",
        "A vendor is breached",
        "Lists what each third party holds, sees its tokens pulling data, hunts keys in the loot.",
        "reflex vendor scope",
    ),
    (
        "v7.0",
        "An AI agent holds the keys",
        "Who can steer each agent and what it would hand over, and the change that gates it.",
        "reflex agents inventory",
    ),
    (
        "v8.0",
        "A person is phished",
        "What a device code phish handed over in Entra, GitHub and AWS, evicted in the order "
        "that holds.",
        "reflex sessions scope",
    ),
    (
        "v9.0",
        "A deploy trust is abused",
        "Every role a GitHub token can mint into, who minted, and the trust closed before the "
        "sessions are revoked.",
        "reflex trust map",
    ),
    (
        "v0.5",
        "Prove it is over",
        "Walks the owner through rotation and proves the old credential dead from the logs.",
        "reflex heal verify",
    ),
]


def index(
    results: dict[str, Any],
    races: list[tuple[str, str]],
    outbreak: dict[str, Any] | None = None,
    vendor: dict[str, Any] | None = None,
    agents: dict[str, Any] | None = None,
    sessions: dict[str, Any] | None = None,
    first: dict[str, Any] | None = None,
    trust: dict[str, Any] | None = None,
) -> str:
    tokens = static("tokens.css").decode("utf-8")
    style = tokens + STYLE + duel_css(first)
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
    rows = {r["adversary"]: r for r in scoreboard(results)}
    caught = rows["camouflage"]["react-v3"]
    figs = [
        (
            f"{applied}",
            f"innocent keys switched off in <b>{days:,}</b> days of normal activity across "
            "held-out simulated companies.",
        ),
        (
            f"{caught['alerted']}/{caught['races']}",
            "races caught against an attacker who copied Reflex's own fingerprint to hide.",
        ),
    ]
    if outbreak:
        ob = {r["contender"]: r for r in outbreak_board(outbreak)}
        o, manual = ob["react-v5"], ob["manual"]["re_stolen"]
        figs.append(
            (
                f"{o['re_stolen']}",
                f"rotated values stolen again in the outbreak race, against {manual} when "
                "rotating from a list by hand.",
            )
        )
    figs.append(("0", "new cloud operations since v1.0.0. The allowlists are pinned by a test."))
    fig_html = "".join(f'<div><span class="big">{_e(n)}</span><p>{t}</p></div>' for n, t in figs)
    plays = "".join(
        f'<div class="play"><span class="v">{_e(v)}</span><div><h3>{_e(h)}</h3>'
        f"<p>{_e(p)}</p><code>{_e(c)}</code></div></div>"
        for v, h, p, c in PLAYS
    )
    proof = "\n".join(
        s
        for s in (
            f"<section>{_trust_section(trust)}</section>" if trust else "",
            f"<section>{_sessions_section(sessions)}</section>" if sessions else "",
            f"<section>{_agents_section(agents)}</section>" if agents else "",
            f"<section>{_vendor_section(vendor)}</section>" if vendor else "",
            f"<section>{_outbreak_section(outbreak)}</section>" if outbreak else "",
        )
        if s
    )
    proof = proof.replace("<table>", '<div class="wide"><table>').replace(
        "</table>", "</table></div>"
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="referrer" content="no-referrer">
<title>Reflex · The hand off the hot stove</title>
<meta name="description" content="Reflex, an open-source responder for leaked and stolen cloud credentials in AWS, Entra and GitHub. Contain first, explain after. Simulated results.">
<link rel="icon" href="{icon}">
<style>{style}</style>
</head>
<body>
<div class="sim">Simulated. Reflex has never been run against a real account. Every number here comes from its race.</div>

<header class="hero band">
<div class="in">
<nav aria-label="Sections"><a class="lockup" href="#top" id="top">{MARK}<span class="word">REFLEX</span></a>
<ul><li><a href="#how">How it works</a></li><li><a href="#covers">What it covers</a></li>
<li><a href="#proof">The races</a></li><li><a href="#trust">Trust</a></li>
<li><a href="#try">Try it</a></li><li><a href="{REPO}">GitHub</a></li></ul></nav>
<div class="top"><div>
<h1>Your leaked cloud key, switched off in minutes, not hours.</h1>
<p class="lede">Reflex is a free, open-source responder for leaked and stolen keys, tokens and
sessions in AWS, Microsoft Entra and GitHub. It reads the logs you already keep, contains with a
move you can undo, then tells you whose key it was, what the attacker did, and proves the old one
dead.</p>
<div class="cta"><a class="btn solid" href="races/flooder-react-v3.html">Watch a race in Arc</a>
<a class="btn" href="{REPO}">Read the code on GitHub</a></div>
</div>
{ARC}
</div>
{_duel(first)}
</div>
</header>

<section class="band"><div class="in">
<h2>Contain first. Explain after.</h2>
<p class="sub">An attacker with a leaked key works at machine speed. People answer alerts at human
speed, and the right console takes longer to find. Reflex is the hand that leaves the hot stove before the brain feels it:
the fast, safe, reversible move comes first, the understanding after.</p>
<div class="figs">{fig_html}</div>
</div></section>

<section class="band tint" id="how"><div class="in">
<h2>One arc, from the leak to proof it is dead.</h2>
<p class="sub">Every incident runs the same four stages. Each one stands alone: start read-only,
measure the false alarms in shadow mode, then let it act.</p>
{FLOW}
<div class="stages">
<div><h3>Sense</h3><p>Learns what each credential normally does from the logs you export, and
alerts on the abuse: leaks, bursts from new places, blinding, footholds.</p><code>reflex sense</code></div>
<div><h3>React</h3><p>Switches the credential and what it made off after a window you can veto.
Caps keep room for the critical alert. Undo is one command.</p><code>reflex react</code></div>
<div><h3>Explain</h3><p>Whose it is, what it can reach, what it did. Every claim is graded
confirmed, possible or unknown. A missing log is a gap, never quiet.</p><code>reflex explain</code></div>
<div><h3>Heal</h3><p>Walks the owner through rotation and proves the old credential dead.
Irreversible steps stay asks for a human.</p><code>reflex heal</code></div>
</div>
</div></section>

<section class="band" id="covers"><div class="in">
<h2>Every way a credential gets out.</h2>
<p class="sub">Keys are pasted into code and stolen from laptops, worms take every secret in a
pipeline, vendors are breached, AI agents are steered, and people are phished. One responder,
one set of rails, for all of it.</p>
<div class="plays">{plays}</div>
</div></section>

<section class="band proof" id="proof"><div class="in">
<h2>Measured in public. Losses included.</h2>
<p class="sub">Every claim on this page comes from a simulated race that anyone can replay from
its seed. Six attackers who have read Reflex's source raced {len(seeds) * 2} times each
(held-out seeds {seeds[0]} to {seeds[-1]}, two speeds) against v2.0.0's behaviour and v3.0's.</p>
<div class="wide"><table>
<tr><th>Adversary</th><th>Measure</th><th>v2.0.0</th><th>v3.0</th></tr>
{board}
</table></div>
<p class="sub after">On {days:,} benign credential-days of held-out synthetic
organisations, v3.0 switched off {applied} credentials that were never attacked. The attacker still reaches its objective in {lost} of v3.0's {len(v3)} races: logs take minutes. Losses are published beside the wins.</p>
{proof}
<section>
<h2>Open Arc on a race</h2>
<p class="sub">Arc is Reflex's console: the incident as the reflex arc runs, a timeline where
every log record travels from the attacker's call to when a responder could read it, the blast
radius, the queue, the gaps and the asks. These are seed {SEED}, at machine speed.</p>
<div class="races">
{"".join(cards)}
</div>
</section>
</div></section>

<section class="band trust" id="trust"><div class="in">
<h2>Built to be trusted with the keys.</h2>
<p class="sub">An automatic responder is only worth running if you can say exactly what it will
never do.</p>
<div class="points">
<div><h3>Read-only by construction</h3><p>Every cloud call goes through an allowlist. The only writes are reversible containment, with <code>mode: react</code>, a matching scope and <code>--execute</code>.</p></div>
<div><h3>Secrets never persist</h3><p>A leaked secret lives in memory only. Reflex keeps its kind, a fingerprint and four characters at each end.</p></div>
<div><h3>Signed releases</h3><p>Every release from v3.0.0 is built from its tag and attested. <a href="{REPO}/blob/main/docs/verify-release.md">Verify one</a>.</p></div>
<div><h3>Honest numbers</h3><p>Simulated, and said so on every page. Losses published beside wins. Live: not measured.</p></div>
</div>
</div></section>

<section class="band" id="try"><div class="in try">
<div><h2>Run a race on your laptop.</h2>
<p class="sub">No cloud account needed. A simulated attacker against Reflex's real pipeline, then
Arc on the result. <code>reflex console</code> serves on 127.0.0.1 with a per-run token, answers
only GET, and changes nothing.</p>
<a class="btn ink" href="{REPO}">Get the code</a></div>
<pre><span class="c"># Python 3.12 and uv</span>
git clone {REPO}.git
cd reflex &amp;&amp; uv sync
uv run reflex race run --attacker flooder \\
  --contender react-v3 --seed {SEED} --out race
uv run reflex console race</pre>
</div></section>

<footer><div class="in"><span>Reflex {_e(__version__)} · MIT · Daniel Guillaumont</span><a href="{REPO}">{_e(REPO.removeprefix("https://"))}</a></div></footer>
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
    first_path: Path | None = None,
    trust_path: Path | None = None,
) -> list[Path]:
    """Write the showroom to ``out``. Returns the pages written."""
    results = json.loads(results_path.read_text("utf-8"))
    outbreak = json.loads(outbreak_path.read_text("utf-8")) if outbreak_path else None
    vendor = json.loads(vendor_path.read_text("utf-8")) if vendor_path else None
    agents = json.loads(agents_path.read_text("utf-8")) if agents_path else None
    sessions = json.loads(sessions_path.read_text("utf-8")) if sessions_path else None
    first = first_race(json.loads(first_path.read_text("utf-8"))) if first_path else None
    trust = json.loads(trust_path.read_text("utf-8")) if trust_path else None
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
        if trust is not None:
            from reflex_responder.race import trust as rtrust

            for c in rtrust.CONTENDERS:
                folder = Path(d) / f"trust-{c}"
                folder.mkdir()
                (folder / rtrust.RACE_FILE).write_text(
                    json.dumps(rtrust.record(SEED, TRUST_ATTACKER, c)),
                    encoding="utf-8",
                    newline="\n",
                )
                page = out / "races" / f"trust-{c}.html"
                page.write_text(
                    export(folder, home="../index.html"), encoding="utf-8", newline="\n"
                )
                pages.append(page)
    home = out / "index.html"
    home.write_text(
        index(results, races, outbreak, vendor, agents, sessions, first, trust),
        encoding="utf-8",
        newline="\n",
    )
    (out / ".nojekyll").write_text("", encoding="utf-8")
    return [home, *pages]

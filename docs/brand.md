# Reflex brand

Reflex is named for the reflex arc: your hand leaves a hot stove before your brain feels the
pain. The fast, automatic move comes first; understanding comes after. Everything in the brand
says that one thing.

## Names

- **Reflex**: the project and the command, `reflex`.
- **Arc**: the console, `reflex console`. It shows one incident as the reflex arc runs: leak,
  first use, alert, ratify window, containment, proof of death.
- **Showroom**: the public site, Arc running on simulated races.

Lines, in order of use:
1. **The hand off the hot stove.**
2. **Contain first. Explain after.**
3. **Gap, not quiet.** (Used where a missing log source is shown.)

## The mark

One flat line, one spike, flat again: a single nerve impulse. The rise is heat (the attacker's
call); the fall is ice (Reflex's move); the line after is calm. It sits on a char square with
rounded corners. Files: `docs/brand/mark.svg`, `docs/brand/wordmark.svg`,
`docs/brand/banner.svg`.

- Keep clear space of one spike width on every side.
- Never recolour it to green or blue only; the heat-to-ice turn is the point.
- At 16 px, use the mark alone.

## The wordmark

`REFLEX`, drawn as strokes on a grid, not set in a font, so it looks the same everywhere. The
`X` is heat: the cut. Square caps, one stroke weight.

## Colour carries meaning

Dark first: Arc is used in a war room at 3 a.m. Each colour means one thing, everywhere.

| Token | Hex | Means |
|---|---|---|
| `--char` | `#0E0C0B` | Background |
| `--soot` | `#17130F` | Panels |
| `--seam` | `#2D2622` | Lines and borders (not text) |
| `--bone` | `#F2ECE6` | Text |
| `--ash` | `#A89D95` | Secondary text |
| `--heat` | `#FF5A1F` | The attacker: its calls, and a leaked credential that still works |
| `--ice` | `#7FD1FF` | Reflex: an action, a contained credential, proof |
| `--amber` | `#FFB224` | Look here: an alert, an ask, a gap, a source not read, Unknown |

Heat and ice differ in lightness and hue, so they hold for red-green colour blindness; every
state also has a shape or label, never colour alone. Text colours meet WCAG AA (4.5:1) on
`--char` and `--soot`; a test checks it (`tests/test_brand.py`).

## Grades have a look

| Grade | Look |
|---|---|
| Confirmed | Solid |
| Possible | Outline |
| Unknown | Dashed amber outline |

## Type

System fonts only: no web fonts, no requests.

| Role | Stack |
|---|---|
| Display (headings, numbers on the arc) | `"Bahnschrift SemiBold Condensed", Bahnschrift, "Avenir Next Condensed", "Roboto Condensed", "Arial Narrow", sans-serif`, bold, sentence case |
| Body | `system-ui, -apple-system, "Segoe UI", Roboto, sans-serif` |
| Data (IDs, times, commands) | `ui-monospace, "Cascadia Mono", "SF Mono", Menlo, Consolas, monospace` |

## Voice

- Plain words, short sentences. Say what happened, then the number, then the grade.
- Times are exact (`09:03:00Z`) or durations (`15m`), never "recently".
- Never "safe" or "secure" without the test that says so. A missing source is a gap, never
  "no activity".
- Every simulated number says **Simulated**.

## The showroom and the banner

Arc is the war room, so it stays dark: a flat night ground, no grid and no glow. Its top bar is
the incident's state as a colour field, with ink on it: heat while the attacker still has access,
ice once it is contained or proved, amber to look here, night when nothing was read. Figures sit
large on a rule in their colour, and controls are pills; the view you are on is bone.

The showroom and the README banner are the daylight face,
and they lead with colour fields rather than a dark page with bright accents:

- **The heat field** is the first screen: the attacker's colour, filling the page edge to edge,
  with `#120A05` ink on it. Its picture is the reflex arc at poster size, labelled with the race's
  own moments, and the finding drawn as two bars: how long the attacker kept working access with
  nobody responding, and against Reflex. On heat, the rise is drawn in ink and the fall in ice.
- **White (night: `--char`)** carries the explaining: figures set large on one rule, the arc's
  four stages, every way a credential gets out.
- **Arc's night ground** carries the proof: every race, losses included.
- **The ice field** carries trust: what Reflex will never do. Ice is Reflex's colour.

Headlines state a finding or a point in sentence case, not a slogan in tracked capitals. A number
on the showroom comes from a published result and says Simulated.

## Motion

One pulse when something new arrives, nothing that loops for its own sake. On the showroom, the
arc draws itself once on load. With
`prefers-reduced-motion`, nothing moves.

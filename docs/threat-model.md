# Threat model

Reflex handles leaked credentials and holds read access across clouds. That makes Reflex itself
worth attacking. This is what could go wrong and what stops it.

| Threat | What stops it | Where |
|---|---|---|
| Reflex changes something during an investigation | Read-only allowlists checked twice: in code before each call, and in a botocore `before-call` hook or httpx request hook right before sending. Writes are blocked before the network. | `safety.py`, `sources/http.py`; tests |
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

# Sessions example (FAKE)

A device code phishing campaign against a fake company, for `reflex sessions`. Every person, ID,
session, device and hashed token here is fake; networks are documentation ranges (attacker
203.0.113.0/24, the company 198.51.100.0/24) and the account is 111111111111.

- alice approves the attacker's code: it registers a device (`MH-…`), adds an authenticator,
  takes a GitHub token with `workflow` scope and an Identity Center session with an admin role.
- bob approves one too: a rogue device and a session.
- carol signs in with device code as she always does: Possible, not Confirmed.
- dave registers a new phone and laptop, and fails a device code sign-in: nothing.
- erin's GitHub token is used from the attacker's network.

`scope_truth.json` is what `reflex sessions scope` must find, at these grades.

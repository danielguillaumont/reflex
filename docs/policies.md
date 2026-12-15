# Reflex policies

A policy file says which alerts would lead to which containment action, and what guards the
action. **In v0.3 nothing is carried out.** [`reflex shadow`](shadow.md) only records what Reflex would
have done. Run `reflex policy check FILE` to validate a file; with no file, it checks the default
pack shipped in `src/reflex_responder/shadow/default.yaml`.

## Reference

```yaml
version: 1                        # required; only 1 exists
mode: shadow                      # required; v0.3 refuses anything else
ratify_window: 15m                # v0.4: time a human has to veto; 0m to 24h, default 15m
follow_children: true             # v2.0: also act on what the credential made (lineage)
caps: {per_hour: 3, per_day: 10}  # the most actions Reflex may want in an hour and a day
never:                            # never contained automatically, whatever fires
  principals: ["arn:aws:iam::111111111111:role/break-glass*"]   # glob patterns
  credentials: ["AKIA000000099EXAMPLE"]
networks:                         # known-good places, by CIDR
  - name: ci-runners
    cidrs: ["198.51.100.128/26"]
    principals: ["arn:aws:iam::111111111111:user/ci-*"]         # default: every principal
policies:
  - name: aws-decoy-or-leaked-key
    when: {detectors: [RFX-S-001, RFX-S-002], provider: aws}
    do: aws.deactivate_access_key
  - name: aws-machine-speed-key
    when: {detectors: [RFX-S-003], provider: aws, min_severity: high}
    do: aws.deactivate_access_key
suppress:
  - detector: RFX-S-005
    principal: "arn:aws:iam::111111111111:user/ml-*"
    until: 2027-06-30             # required: suppressions expire
    reason: "ML team starting on Bedrock, ticket SEC-123"
```

Accepted.

**What each part does:**

- **`policies`**: the first rule whose `when` matches a signal names the action. A rule only
  matches a credential its action can act on. For example, `aws.deactivate_access_key` never
  matches an `ASIA…` session, and `aws.revoke_role_sessions` only matches sessions.
  `min_severity` is one of `info`, `warning`, `medium`, `high` or `critical`.
- **`networks`**: an address in a listed range counts as a known place for the burst
  (`RFX-S-003`) and new-network (`RFX-S-006`) detectors, but only for matching principals. It
  never silences a decoy (`RFX-S-001`), a known leak (`RFX-S-002`) or session theft
  (`RFX-S-004`). Use it for runner pools and egress ranges that change address. It also hides an
  attacker working from inside the range, so keep ranges narrow and scoped to principals.
- **`suppress`**: silences one detector for a principal (glob) or a credential until a date, with
  a reason. `reflex sense --policy` and `reflex corpus score --policy` report how many signals
  were suppressed.
- **`follow_children`** (v2.0, lineage): when Reflex would act on a credential, or ask a human
  to, it also decides on what that credential made from an hour before the alert onwards:
  - an access key it created is deactivated;
  - a role session it started has its role's sessions revoked;
  - a secret added to an Entra app (read from the directory audit log) disables the app's
    service principal, because removing one secret would leave the other;
  - a deploy key or webhook a GitHub token created is an ask (Tier 2).

  Children of children are followed too, and every child passes the never-list and the caps.
  Default `false`; the default pack and the example react policy turn it on.
- **A rule's `ratify_window`** (v2.0) overrides the policy's for that rule alone, with the same
  0m to 24h limit. The example policy acts on `RFX-S-007` with `0m`: a key reported exposed in
  public is found by attackers within minutes, and the action is reversible.
- **`caps.order`** and **`caps.reserve_critical`** (v3.0): with `order: severity`, due actions
  are tried critical first, then by due time; `reserve_critical` actions an hour (and a day)
  are kept for critical alerts. Without them an attacker could trip alerts on cheap
  credentials first and use up the caps before the real one. With `order: severity` a
  decision also counts actions on both sides of its time, since decisions don't come in event
  order (logs arrive late). Defaults: `time` and `0`, as before v3.0; the default pack and the
  example react policy set `severity` and `3`, with `per_hour: 6` and `per_day: 12`, so
  non-critical alerts keep v2.0's 3 an hour and a critical incident (a key, what it made, a
  role session) still has room after a flood. The contested race chose these numbers
  ([results-v3.0-races.md](results-v3.0-races.md)).
- **`never`**, **`caps`** and **`ratify_window`** guard decisions in [`reflex shadow`](shadow.md), and
  later the real actions in v0.4.

## Actions

From `src/reflex_responder/catalogs/actions.yaml`. Every API call is unverified: v0.4 must
check each one against vendor docs before it makes it.

| Action | Provider | Tier | Acts on | Undo |
|---|---|---|---|---|
| `aws.deactivate_access_key` | aws | 1 | access keys | reactivate the key |
| `aws.deny_all_inline` | aws | 1 | access keys (the whole user) | delete the inline policy |
| `aws.revoke_role_sessions` | aws | 1 | sessions (every live session of the role) | delete the inline policy |
| `entra.disable_service_principal` | entra | 1 | app secrets (the whole app) | enable it again |
| `entra.remove_client_secret` | entra | 2 | app secrets | none |
| `github.revoke_token` | github | 2 | tokens | none |
| `github.remove_deploy_key` | github | 2 | a deploy key a token made (lineage) | none |
| `github.remove_webhook` | github | 2 | a webhook a token made (lineage) | none |

Tier 1 actions are reversible, so v0.4 may take them on its own inside the guards. Tier 2
actions are irreversible, so Reflex only asks a human.

## Refused files

Each example below is checked by the tests, so this list stays true.

### A mode that doesn't exist

```yaml
version: 1
mode: enforce
policies: []
```

Refused with: `line 2: mode: mode must be shadow (record what Reflex would do) or react (do it)`

### React without a scope

```yaml
version: 1
mode: react
never:
  principals: ["arn:aws:iam::*:role/Reflex*"]
```

Refused with: `mode react needs a scope: list the aws_accounts and entra_tenants Reflex may act in`

### React that could contain Reflex itself

```yaml
version: 1
mode: react
scope:
  aws_accounts: ["111111111111"]
```

Refused with: `never.principals must cover Reflex's own role arn:aws:iam::111111111111:role/ReflexReadOnly`

### An account ID that YAML turned into a number

```yaml
version: 1
mode: react
scope:
  aws_accounts: [12345]
never:
  principals: ["arn:aws:iam::*:role/Reflex*"]
```

Refused with: `isn't a 12-digit AWS account ID`

### A react policy Reflex accepts

```yaml
version: 1
mode: react
scope:
  aws_accounts: ["111111111111"]
  entra_tenants: ["00000000-0000-4000-8000-000000000001"]
never:
  principals: ["arn:aws:iam::*:role/Reflex*", "*break-glass*"]
policies:
  - name: aws-decoy-or-leaked-key
    when: {detectors: [RFX-S-001, RFX-S-002], provider: aws}
    do: aws.deactivate_access_key
```

Accepted.

### An unknown key

```yaml
version: 1
mode: shadow
policies:
  - name: leaks
    when: {detectors: [RFX-S-002], provider: aws}
    do: aws.deactivate_access_key
    colour: red
```

Refused with: `line 7: policies[0].colour: unknown key 'colour'`

### An action for the wrong provider

```yaml
version: 1
mode: shadow
policies:
  - name: leaks
    when: {detectors: [RFX-S-001, RFX-S-002]}
    do: aws.deactivate_access_key
```

Refused with: `line 4: policies[0]: aws.deactivate_access_key only works on aws, but these detectors can also fire for entra, github; add 'provider: aws' under 'when'`

### An unknown detector

```yaml
version: 1
mode: shadow
policies:
  - name: typo
    when: {detectors: [RFX-S-030]}
    do: aws.deactivate_access_key
```

Refused with: `policies[0].when.detectors: unknown detector 'RFX-S-030'`

### An unknown action

```yaml
version: 1
mode: shadow
policies:
  - name: nuke
    when: {detectors: [RFX-S-004]}
    do: aws.delete_user
```

Refused with: `line 6: policies[0].do: unknown action 'aws.delete_user'`

### An expired suppression

```yaml
version: 1
mode: shadow
suppress:
  - detector: RFX-S-005
    principal: "arn:aws:iam::111111111111:user/ml-*"
    until: 2020-01-31
    reason: "ML pilot"
```

Refused with: `line 6: suppress[0].until: expired on 2020-01-31; remove it or set a new date`

### A suppression without a reason

```yaml
version: 1
mode: shadow
suppress:
  - detector: RFX-S-005
    principal: "arn:aws:iam::111111111111:user/ml-*"
    until: 2027-06-30
    reason: "  "
```

Refused with: `line 7: suppress[0].reason: a suppression needs a reason someone else can check`

### A suppression for a whole detector

```yaml
version: 1
mode: shadow
suppress:
  - detector: RFX-S-003
    until: 2027-06-30
    reason: "too noisy"
```

Refused with: `line 4: suppress[0]: name a principal or a credential: a suppression can't silence a whole detector`

### A range that covers everything

```yaml
version: 1
mode: shadow
networks:
  - name: everywhere
    cidrs: ["0.0.0.0/0"]
```

Refused with: `line 5: networks[0].cidrs: '0.0.0.0/0' covers every address, which would hide every burst`

### Something that isn't a range

```yaml
version: 1
mode: shadow
networks:
  - name: office
    cidrs: ["198.51.100.10/24"]
```

Refused with: `isn't a network in CIDR form`

### Caps the wrong way round

```yaml
version: 1
mode: shadow
caps: {per_hour: 5, per_day: 2}
```

Refused with: `line 3: caps: per_day can't be lower than per_hour`

### A ratify window over a day

```yaml
version: 1
mode: shadow
ratify_window: 2d
```

Refused with: `line 3: ratify_window: can't be longer than 24h`

### Two policies with one name

```yaml
version: 1
mode: shadow
policies:
  - name: same
    when: {detectors: [RFX-S-004]}
    do: aws.revoke_role_sessions
  - name: same
    when: {detectors: [RFX-S-005]}
    do: aws.deactivate_access_key
```

Refused with: `policy names must be unique: same`

### A missing version

```yaml
mode: shadow
```

Refused with: `version: required`

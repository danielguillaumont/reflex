# Vendor: when a vendor you connected is breached

`reflex vendor` (v6.0) is for the day a vendor tells you, or the news does, that its tokens into
its customers' systems were stolen. It works from files you export, and changes nothing.

## 1. Grants: what each integration can reach

```bash
uv run reflex vendor grants --out vendor/ \
  --entra entra-export/ --entra-tenant YOUR-TENANT-ID \
  --github installations.json \
  --salesforce oauth-tokens.json
```

It writes `vendor/grants.json` and `vendor/grants.md`: every integration with its publisher, its
permissions, a reach class, who consented and when it was last used.

| Reach | Means |
|---|---|
| `admin` | It can make credentials or change who can do what: an Entra app with `Application.ReadWrite.All` or `Directory.ReadWrite.All`; a GitHub app that can write workflows, secrets or settings; a Salesforce app with `full` |
| `write` | It can change data |
| `read-all` | It reads whole data sets: every user's mail or files, every repository, every record its user can see |
| `read` | Narrower reads |
| `unknown` | The export doesn't say. Never read as harmless |

Two standing risks are listed: an `admin` grant held by a third party (or an app whose owner the
export doesn't name), and a grant unused for 90 days. Microsoft's own first-party apps are counted,
not listed. A platform you don't export is a gap.

### Exporting

Run these yourself, with an account that can read them. Reflex never calls these services.

**Entra** (one folder, each file a Graph response as returned):

```bash
az rest --url "https://graph.microsoft.com/v1.0/servicePrincipals?\$top=999" > entra-export/servicePrincipals.json
az rest --url "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?\$top=999" > entra-export/oauth2PermissionGrants.json
# For each service principal ID: its app role assignments, merged into one {"value": [...]}
az rest --url "https://graph.microsoft.com/v1.0/servicePrincipals/ID/appRoleAssignments" > ...
az rest --url "https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities" > entra-export/signInActivity.json
```

TODO(verify): paging (`@odata.nextLink`) for large tenants, and whether the sign-in activity
report needs a P1 or P2 licence and the beta endpoint.

**GitHub:**

```bash
gh api --paginate /orgs/YOUR-ORG/installations > installations.json
```

The list doesn't name each app's owner. To mark your own apps, add `"app_owner"` to each
installation from `gh api /apps/APP-SLUG` (its `owner.login`). GitHub OAuth apps are not listed:
GitHub's API shows OAuth app access per user.

**Salesforce:**

```bash
sf data query --json --query "SELECT Id, AppName, UserId, CreatedDate, LastUsedDate, UseCount FROM OauthToken" > oauth-tokens.json
```

TODO(verify): OauthToken field names against Salesforce's object reference. The token list has no
scopes; add a `Scopes` value per row from the connected app's settings (for example
`api refresh_token`) to get a reach class. Without it, reach is unknown.

## 2. Scope: what the breach exposed

Write what the vendor or an advisory says as a YAML file:

```yaml
name: Example Chat OAuth tokens stolen
vendor: Example Chat
window: {from: 2026-12-12T00:00:00Z, to: 2026-12-14T23:59:59Z}
apps:                      # what the advisory names, per platform
  entra: ["<app ID>"]
  github: ["<app slug>"]
  salesforce: ["<connected app name>"]
publisher:                 # to catch the vendor's other apps
  names: ["Example Chat*"]
  ids: ["<verified publisher ID or owner tenant>"]
secrets_taken: true        # the vendor says its store of customer secrets was taken
iocs: {networks: ["203.0.113.0/24"], user_agents: ["python-requests/2.32.4"]}
```

List what you gave the vendor in `shared.yaml`, by ID or fingerprint only (Reflex refuses a file
that looks like it holds a value):

```yaml
shared:
  - {credential: AKIA..., kind: aws_access_key, label: S3 export key, principal: arn:aws:iam::...:user/x}
  - {credential: "sha256:...", kind: openai_api_key, label: AI assist key}
```

Then:

```bash
uv run reflex vendor scope --advisory advisory.yaml --grants vendor/ \
  --shared shared.yaml --loot vendor/ --out outbreak/
uv run reflex outbreak plan --dir outbreak/ --reach outbreak/reach.yaml
```

| Exposed | Grade |
|---|---|
| A grant whose app the advisory names | Confirmed |
| Another app from the same publisher or name | Possible: vendors publish several apps |
| A credential you gave the vendor | Confirmed if its secret store was taken, Possible otherwise |
| A credential found in the data (`vendor loot`) | Confirmed |

The output is an outbreak list ([outbreak.md](outbreak.md)), so everything from there works:
`plan` blocks each grant before the keys found in what it could read, `declare` lets React
disable a Confirmed Entra grant's service principal (v0.4's reversible action, under
`caps.outbreak`), and `status` exits 9 until every grant is disabled or marked and every
credential is proven dead or marked. GitHub and Salesforce grants are steps for a person, given
in the plan.

## 3. Pulls: what the integration did

Export Salesforce's event logs (Event Monitoring; one CSV per event type and day) and give them
to Sense or the hunt with your other logs:

```bash
uv run reflex sense logs/*.json eventlogs/ApiTotalUsage-*.csv --out sense/
uv run reflex vendor hunt logs/*.json eventlogs/*.csv --advisory advisory.yaml --out vendor/
```

- `RFX-S-015` flags an integration reading at least 10,000 rows in an hour when that is ten
  times its busiest hour before, or includes an object it never read (critical for User or Case,
  or 100,000 rows). The alert lists the objects and row counts.
- `RFX-S-016` flags five or more integration tokens (an app and the user it acts as) first used
  from one network within an hour: stolen tokens being tested in bulk.
- `vendor hunt` lists every event from the advisory's networks or user agents (Confirmed) and
  every event by an app it names, in its window, from elsewhere (Possible: the vendor's traffic
  or the attacker's from an address the advisory doesn't list). It exits 5 on a Confirmed match.
  A log you didn't give is a gap.

Salesforce's `USER_AGENT` column in event logs is a numeric client code, so user agent IOCs
match only in logs that carry the text (CloudTrail, Entra, GitHub). TODO(verify): event log
column names per event type.

## 4. Loot: the credentials in what was taken

The attacker searches what it took for keys. Search it first. Export the objects the grant could
read (Salesforce's data export writes one CSV per object; JSON and JSONL work too) and run:

```bash
uv run reflex vendor loot --export salesforce-export/ --out vendor/
uv run reflex vendor scope --advisory advisory.yaml --grants vendor/ --loot vendor/ --out outbreak/
uv run reflex sense logs/*.json --leaks vendor/loot.jsonl --out sense/
```

It finds every credential intake recognises (AWS key IDs, GitHub, Entra, OpenAI, Google, Hugging
Face, npm and PyPI) as Confirmed, and a password or secret after a keyword (or beside a Snowflake
address) as Possible. It exits 5 if it finds any.

What it keeps: an AWS key ID (not a secret), a GitHub `hashed_token`, or a fingerprint, the first
and last four characters where intake keeps them (never for a password), the record ID and the
field name. Record text and values stay in memory; every file is checked for anything that looks
like a secret before it is written, and nothing is written if one does. Treat the export itself
as the sensitive file it is: delete it when you are done.

`loot.jsonl` works with `--leaks`: an AWS key or GitHub token found in a support case is a known
leak to Sense, so React can switch it off before the attacker uses it.

## 5. The vendor race

```bash
uv run reflex race bench --release 6.0 --out race-bench/
uv run reflex race vendor --seed 111 --contender react-v6 --out vendor-race/
```

Simulated. A vendor is breached and its tokens into a fake company go with it. `manual` acts on
the vendor's notice; `react-v5` adds v5.0's React; `react-v6` is alerted by Salesforce's event
logs, blocks the vendor's grants, runs loot and contains the keys it finds. The results are in
[results-v6.0.md](results-v6.0.md), with every assumption named and the keys used before Reflex
could act published as losses.

## 6. In Arc

Point Arc at the folder `vendor grants`, `hunt` and `loot` wrote to, or at a vendor race:

```bash
uv run reflex console vendor/
uv run reflex console vendor-race/
```

The Vendor view (key 8) shows every grant coloured by what it can reach, with its standing risks,
the hunt's matches and the credentials loot found. A step not run is a gap there, not a clean
result.

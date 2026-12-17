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

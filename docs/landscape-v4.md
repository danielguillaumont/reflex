# Landscape for v4.0: how security tools show an incident

Research for v4.0 (BUILD_PLAN section 24), done 2026-12-16 from public pages. Vendor claims are
as their authors state them; nothing here was run.

## Graphs people act on

- **BloodHound Community Edition** (SpecterOps) uses graph theory to show identity attack paths;
  v8 added OpenGraph, attack paths beyond Active Directory and Entra ID
  ([launch post](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph/),
  [product page](https://specterops.io/bloodhound-community-edition/)). Its stack is a web UI on a
  Go API with PostgreSQL and Neo4j, as one overview describes it
  ([Wiz Academy](https://www.wiz.io/academy/bloodhound-overview)), and it is point in time.
- **Taken:** the blast radius as a graph, centred on the leaked credential. **Left:** a graph
  database and a query language; an incident's lineage is small.

## Incident timelines

- **Grafana Incident** builds one chronological timeline of events, messages and actions, and
  turns it into the review ([Grafana Incident](https://grafana.com/products/incident)).
- **incident.io** puts alerts on the incident timeline
  ([changelog](https://incident.io/changelog/alert-timeline)); **ServiceNow** lets admins pick what
  the timeline shows ([docs](https://docs.servicenow.com/bundle/xanadu-security-management/page/product/security-incident-response/concept/sir-new-ui.html)).
- openstatus wrote up four iterations of one incident timeline
  ([post](https://www.openstatus.dev/blog/four-iterations-of-an-incident-timeline)).
- A practitioner guide says mapping blast radius needs a dependency graph, recent changes,
  ownership and history, usually in separate tools
  ([Unblocked](https://getunblocked.com/blog/map-blast-radius-incidents-ai-tools/)).
- **Taken:** one timeline with lanes. **New in Reflex:** each log record is drawn from when it
  happened to when it could be read, because log delay is where responders lose the race
  (docs/results-v1.0.md).

## Local web UIs are attacked

- **Glances** CVE-2026-32632: its web UI and REST API had no Host check, so DNS rebinding reached
  them; the fix is a Host allowlist
  ([SentinelOne](https://www.sentinelone.com/vulnerability-database/cve-2026-32632/)).
- **Playwright MCP** CVE-2025-9611 added `allowedHosts` for rebinding protection
  ([SentinelOne](https://www.sentinelone.com/vulnerability-database/cve-2025-9611/)).
- **MCP TypeScript SDK**: rebinding protection was off by default; now on for localhost
  ([GHSA-w48q-cv73-mx4w](https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-w48q-cv73-mx4w)).
- GitHub Security Lab on localhost, CORS and rebinding
  ([post](https://github.blog/security/application-security/dns-rebinding-attacks-explained-the-lookup-is-coming-from-inside-the-house/));
  NCC Group's prevention notes
  ([wiki](https://github.com/nccgroup/singularity/wiki/Preventing-DNS-Rebinding-Attacks)).
- **Taken (BUILD_PLAN 24.4):** loopback only, a Host allowlist, a per-run token on every request
  including assets, GET only, no CORS, a strict CSP. Writes stay on the command line.

## Publishing the showroom

- GitHub's `actions/deploy-pages` moved to v5 in 2026 (Node 24)
  ([repository](https://github.com/actions/deploy-pages)). The workflow pins it, and
  `configure-pages` and `upload-pages-artifact`, by commit, as `release.yml` does.

# Security Checks

Audits the workloads of an Azion account against the hardening checklist for AI-driven automated attacks (`blog-post.md`): Origin Shield, WAF in Blocking, Bot Manager, rate limiting, network lists, firewall rule order, TLS and certificates, security headers and DNS. Each condition that fails becomes a risk with a severity and a recommendation.

The workload list (domains on v3 accounts) loads one page of 25 at a time from the API, with Previous and Next. The search box queries the API (`search`), so it finds workloads on pages not loaded yet. Pick workloads across pages and scan them, or use "Scan all", which fetches the full list only when the scan starts. Results are saved in `localStorage`, scoped to the signed-in account, and every new scan is compared with the previous one, so the UI and the PDF report show what was resolved, what is new and how the score evolved.

## Layout

```
DESIGN.md                        kit design rules
README.md
azion.config.mjs                 Storage, connector, Function, Application rules, Workload
package.json
public/
  index.html
  app.js                         tabs, workload table, drawer, scan queue and progress, report view
  views.js                       Overview, Risks and Domains tabs, control tiles, header strip
  charts.js                      score gauge, severity bar, stacked rows, trend chart, badges (SVG, kit tokens)
  consumption.js                 accounting and consumption GraphQL queries, consolidation, coverage, CSV
  account-checks.js              account-wide checks: Data Stream, DNSSEC, unused resources
  activity.js                    threat activity (Real-Time Events) and traffic health (Real-Time Metrics)
  activity-view.js               Insights > Activity and Traffic
  consumption-view.js            Consumption tab: tiles, monthly bars with projection, coverage, product table
  api.js                         Azion API v4 and v3 calls through the Function, pagination
  checks.js                      check catalog and scanner
  store.js                       localStorage history and scan diff
  report.js                      report markup
  switch.js                      switch account dialog
  ui.js                          DOM, tags, state icons, sparkline and chart helpers
  app.css
scripts/
  dev.mjs                        local server, statics + Function on one origin
  deploy.sh
src/functions/
  main.js                        routes
  probe.js                       origin reachability probe
  site-check.js                  DNS, certificate and security headers of the workload domains
  surface.js                     subdomains in public certificates (crt.sh) that no workload serves
  switch-account.js              switch account through the Console session
  community-auth.js              kit session handler, never edit
```

## Pages

"Security Checks", the app name, is the original page: workload metrics, the workload list with scans, the drawer and the report. Two pages were added in the header nav. Pages live in the URL hash, so back, forward and shared links keep the view.

| Page | Hash | Shows |
|---|---|---|
| Security Checks | (none) | Metrics, the workload list with score, trend and open risks per severity, selection and scans. The drawer adds control tiles (worst finding per control) and domain cards |
| Insights › Overview | `#insights` | Hardening score gauge (controls applied, not effectiveness), hardening by pillar (radar: App protection, Encryption, Web exposure, Origin, Monitoring, DNS and surface, Governance), account-wide controls, open risks by severity (click a severity to filter Risks), "Fix first" (risk types ranked by severity weight times affected workloads), risks by control, score over time with good and at-risk bands, workloads with the lowest score |
| Insights › Risks | `#insights/risks` | Open risks grouped by check, filtered by severity, control or check, with the recommendation once and the affected workloads and resources |
| Insights › Activity | `#insights/activity` | Last 7 days of Real-Time Events: attacks blocked by the WAF, passed because the WAF is in Learning, and detected under the threshold, per day and per attack family; hosts where attacks passed; reconnaissance signatures (sensitive files, admin panels, API discovery, traversal, scanner tools) with how many were answered with success; the most active scanning addresses (24 h); Bot Manager categories when the account has it. Observed activity, not effectiveness |
| Insights › Traffic | `#insights/traffic` | Last 7 days of Real-Time Metrics: requests per day by status class, share served from cache, 4xx and 5xx per host |
| Insights › Domains | `#insights/domains` | Every scanned domain, worst first, with the certificate (days left), HTTPS, header grade and a strip of the six headers, and DNS. Below, subdomains of the account domains found in public certificates that no workload serves, and where they answer |
| Consumption | `#consumption` | Year-to-date usage by product and month (accounting API), tiles with the month so far, its projection and the previous month, monthly bars per metric, protection coverage per workload over the last 30 days (one bar per workload split into requests inspected by the WAF, through the Firewall without WAF, and without the Firewall; gaps under 0.5% are treated as metric rounding; filters for traffic without the Firewall and WAF on less than half) and the full table with CSV download. Prices, reservation and overage are not shown |
| Report | `#report` | Printable report with the same charts, the domain table and one section per workload |

Hashes of the first tabbed version (`#overview`, `#risks`, `#domains`, `#workloads`) land on the matching page.

Charts are inline SVG and CSS on the kit tokens (`--status-*`, `--surface-*`, `--text-*`, `--brand-orange`), so they follow the light and dark themes and print in color. Percentages never overstate (`public/format.js`): 100% only when complete, one decimal between 99% and 100%, "<1%" for a small non-zero share.

## Checks

| Id | Severity | Risk | Source |
|---|---|---|---|
| `ORG-REACH` | critical | Origin accepts connections from outside Azion | probe |
| `ORG-SHIELD` | high | Origin Shield module disabled on the connector | v4 connector |
| `ORG-ACL` | medium | Origin IP ACL disabled in Origin Shield | v4 connector |
| `ORG-HTTP` | medium | Transport policy or origin protocol policy is not HTTPS only | v4 connector, v3 origin |
| `FW-MISSING` | critical | Workload deployment has no firewall | v4 deployment |
| `FW-INACTIVE` | critical | Firewall inactive | v4 firewall |
| `FW-RATE` | high | No active rule with `set_rate_limit` | firewall rules |
| `FW-NETPROT` | medium | Network Protection module disabled | v4 firewall |
| `FW-NETLIST` | low | No Deny or Drop rule matching a network list | firewall rules |
| `WAF-MODULE` | critical | WAF module disabled on the firewall | v4 firewall |
| `WAF-NONE` | critical | No active rule applies a WAF | firewall rules |
| `WAF-MODE` | critical | A rule applies the WAF in a mode other than `blocking` | firewall rules |
| `WAF-SCOPE` | medium | No WAF rule matches every path (excluding only static extensions still counts as every path) | firewall rules |
| `WAF-EXC-COUNT` | medium at 10, high at 25 | Active WAF exceptions | WAF exceptions |
| `WAF-EXC-BROAD` | high | Exception for every rule (`rule_id` 0) or every path without conditions | WAF exceptions |
| `WAF-SENS` | medium | Threat family at `lowest` sensitivity | WAF thresholds |
| `FW-ORDER-ALL` | critical | An active Deny, Drop or custom response rule matches every request (no criteria, or only every path) | firewall rules |
| `FW-ORDER-DEAD` | high | Active rules after that rule, which never run | firewall rules |
| `FW-COND` | medium | A condition compares the URI or query with a host name, so it is never true | firewall rules |
| `WAF-OFF` | high | A rule that applies a WAF is inactive | firewall rules |
| `BOT-NONE` | high | No active firewall rule runs a Bot Manager function instance (by name with Bot Manager args or none, by the args `action` and `threshold`, or Radware/ShieldSquare) | firewall functions |
| `BOT-MODE` | high | The Bot Manager instance only observes: `action` is `allow` or missing, or `redirect`/`custom_html` lacks its parameter. Inconclusive without a threshold, or for Radware, whose mode the API does not expose | function instance args and function default args |
| `TLS-MIN` | medium | Workload minimum TLS below 1.2 | v4 workload |
| `TLS-REDIRECT` | medium | HTTP ports open without a `redirect_http_to_https` rule | workload, application rules |
| `TLS-CERT-EXP` | high when expired or 15 days or less, medium up to 30, low up to 60 | Certificate attached to the workload close to expiry. Automatic renewal (managed or Let's Encrypt) lowers 30 days or less to low and passes 31 to 60. Pending issuance is medium | workload, v4 certificate |
| `TLS-CERT-HOST` | high | The domain presents a certificate that does not cover it, has expired or has an incomplete chain | site check |
| `HDR-GRADE` | low for grade B, medium for C and D | Security headers of the home page, graded A to D by how many of six are missing or weak: HSTS with `max-age`, CSP without `unsafe-inline`, `unsafe-eval` or a bare `*`, X-Frame-Options or `frame-ancestors`, `nosniff`, Referrer-Policy, Permissions-Policy. Graded only on 2xx or 3xx answers. A JSON answer is graded only on HSTS and `nosniff` (A, B or C), and a redirect only on HSTS (A or B) | site check |
| `HDR-LEAK` | low | `X-Powered-By`, or a `Server` header with a version (Azion's own Server header is ignored) | site check |
| `FW-TRAFFIC` | critical | Under 95% of the last 30 days of requests ran with an active Firewall (workloads with 1,000+ requests; a workload without a Firewall is reported by `FW-MISSING` with its traffic) | consumption API |
| `WAF-COVERAGE` | high when no request reached the WAF, medium under 50% | Share of the last 30 days of requests the WAF inspected (static files left out on purpose count as not inspected; not evaluated when no rule applies a WAF) | consumption API |
| `FW-NORULES` | high | An active Firewall has no active rule | firewall rules |
| `FW-DDOS` | medium | DDoS Protection module disabled on the Firewall | v4 firewall |
| `GOV-DEBUG` | low | Debug on in the Application or the Firewall | v4 application, firewall |
| `DNS-AZION` | high, low when the name does not resolve | The domain resolves to another destination or a private address instead of Azion. Only A records is inconclusive, because an Edge DNS ANAME answers the same way | site check, dns.google |
| `WL-DOMAIN` | low | Default workload domain serves the app while custom domains exist | v4 workload |

Hardening score: it measures which protections are applied and how they are configured, not how effectively they block attacks (that needs traffic and security event analysis). The app says so next to every score. It is the severity-weighted share of evaluated checks that passed (critical 25, high 10, medium 5, low 2). Inconclusive and not applicable checks are left out.

## Static content

A workload that serves only static files has no user input for a WAF, rate limit or Bot Manager to protect, so the app never recommends them there. When a workload is marked as static content only, every WAF check (`WAF-MODULE`, `WAF-NONE`, `WAF-MODE`, `WAF-SCOPE`, `WAF-OFF`, `WAF-SENS`, `WAF-EXC-COUNT`, `WAF-EXC-BROAD`), `FW-RATE`, `BOT-NONE` and `BOT-MODE` become not applicable, `FW-NETLIST` rises to medium, and `FW-MISSING` recommends a Firewall with Deny or Drop rules by Network List only. The mark is guessed from the workload's own domains, leaving out the Azion default domain: every one of them has to look static (`static`, `assets`, `cdn`, `img`, `media`, `files`, `fonts`, `downloads` and their Portuguese forms), so one dynamic domain keeps the checks. The name decides only when the workload has no domain of its own. The user overrides it in the drawer.

## Account-wide checks

Run once per account, from "Check the account" in Insights › Overview and after every "Scan all", saved apart from the workloads (`account` in the storage key) and shown in Overview, Risks ("Account-wide"), the pillars and the report.

| Id | Severity | Risk | Source |
|---|---|---|---|
| `OBS-STREAM` | medium | No active Data Stream reads the Workloads source | Data Stream (inputs only; outputs hold destination credentials and are never read into a finding) |
| `OBS-WAF-EVENTS` | low | No active Data Stream reads the WAF source | Data Stream |
| `DNS-DNSSEC` | low | Edge DNS zone without DNSSEC | Edge DNS |
| `GOV-FN-UNUSED` | low | Functions with no instance (`reference_count` 0) | Functions |
| `GOV-ORPHAN` | low | Firewalls and Applications no workload deployment uses | deployments |
| `GOV-NETLIST-UNUSED` | low | Network Lists no rule of a Firewall in use reads | firewall rules |
| `GOV-WAF-UNUSED` | low | WAF rule sets no rule of a Firewall in use applies | firewall rules |
| `GOV-CERT-UNUSED` | low | Certificates no workload uses | workloads |
| `GOV-IDLE` | low | Active workloads without requests in 30 days | consumption API |

Unused configuration is skipped above 250 workloads and Firewalls, to keep the scan short. A read that fails (a deployment, the rules of a Firewall, a workload) makes the checks that depend on it inconclusive: a failed read never turns into "unused". A GraphQL answer with any error fails the whole query, even when it carries partial data, so a failed alias never reads as zero traffic.

## Pillars

The Overview groups controls into the pillars of the SA "Security Assessment" (App protection: WAF, Firewall, Bot Manager; Encryption: TLS; Web exposure: security headers; Origin: Origin Shield; Monitoring; DNS and surface; Governance) and shows the same weighted score per pillar over every scanned workload and the account-wide checks. A pillar with nothing evaluated shows n/a.

## Activity and traffic

`public/activity.js` reads `workloadEvents` and `workloadMetrics`, and falls back to `httpEvents` and `httpMetrics` on accounts with the older schema. WAF outcomes come from the event fields: `wafBlock` 1 and `wafLearning` 0 is blocked, `wafBlock` 1 and `wafLearning` 1 passed because the WAF is in Learning, `wafBlock` 0 with an attack family was detected under the threshold. Reconnaissance signatures are counted twice, every probe and probes answered with 2xx or 3xx; a success can be a real exposure or a site that answers 200 for any path, as the page says. Queries are split and run in parallel to stay under the API time limit.

## Attack surface

`POST /api/surface` takes no input. The Function lists the workloads with the caller's credentials, takes up to 5 registrable domains (second-level suffixes such as `com.br` handled), reads their names from crt.sh, and resolves through dns.google up to 60 names that no workload serves. It runs only with External checks on, since it sends the domains to crt.sh and dns.google.

## Consumption

The Consumption tab and the traffic checks read the Azion GraphQL APIs as the signed-in user, through the same proxy:

| Query | Path | Use |
|---|---|---|
| `accountingDetail` grouped by product and metric, one alias per month | `/v4/accounting/graphql` | Year-to-date table, tiles, monthly bars. Stock metrics (`*_rules`, `*_zones`, plan days) show the last month with data, not a sum; `cdn_requests` joins `application_requests` when their months do not overlap (same rules as the SA flow "Consumo Executivo v5") |
| `workloadConsumptionMetrics` for Applications (`requests`, `waf_requests`), and `requests` with `isEdgeFirewallActive: true` | `/v4/consumption/graphql` | Protection coverage, `FW-TRAFFIC`, `WAF-COVERAGE` |

A user without billing read access gets a message instead of the tab, and the scan skips the traffic checks. Coverage shows where the controls reach, not how well they block.

## Contract notice

Fixes that enable or widen a contracted product add consumption. Their recommendation carries a notice to check the contract (is the product included?) and the contracted reservation, if any, before enabling it: WAF (`WAF-MODULE`, `WAF-NONE`, `WAF-MODE`, `WAF-SCOPE`, `WAF-OFF`), Bot Manager and Functions (`BOT-NONE`, `BOT-MODE`), Firewall (`FW-MISSING`, `FW-INACTIVE`) and Origin Shield (`ORG-SHIELD`, `ORG-ACL`). The list is `BILLABLE` in `public/checks.js`.

## Site check

For each workload domain (up to 10, wildcards skipped), `POST /api/site-check` runs two tests from the Function:

| Test | How | Feeds |
|---|---|---|
| HTTPS request | `GET https://<domain>/`, no redirects followed, 8 s timeout | `TLS-CERT-HOST`, `HDR-GRADE`, `HDR-LEAK` |
| DNS | `dns.google` DNS-over-HTTPS, type A with the CNAME chain | `DNS-AZION` |

The Function receives only a workload id, reads the workload with the caller's credentials and checks only its domains. Only the graded headers, `Content-Type`, `Location` (without query string), `Server` and `X-Powered-By` reach the browser, never cookies or the body. The DNS test follows the "External checks" checkbox, which also controls check-host.net. The HTTPS request leaves from Azion infrastructure, so a Firewall rule that drops Azion addresses makes it inconclusive, not a risk.

## Origin probe

Origins come from the `set_connector` behaviors of the application request rules (v4 connectors). Every application is also checked for v3 origins (`/v3/edge_applications/{id}/origins`), which is where v3 accounts keep them. Storage, live ingest, object storage and Azion-hosted addresses are skipped.

For each address and scheme allowed by the transport policy, `POST /api/probe` runs two tests:

| Test | From | Expected |
|---|---|---|
| Direct | the Function, on Azion infrastructure (`fetch`, 6 s timeout) | any HTTP answer or TLS error |
| External | 4 public check-host.net nodes (`check-tcp`) | connection refused or timed out |

| Direct | External | Result |
|---|---|---|
| any | open on any node | `ORG-REACH` fails, critical |
| reachable | closed on every node | pass |
| unreachable | closed | inconclusive, origin may be down |
| any | error or unfinished | inconclusive |

The Function never probes a URL sent by the browser: it receives a connector id or an application id and origin key, reads the resource with the caller's credentials and probes only its addresses. The external test sends origin hosts and ports to check-host.net. Users turn it off with the "External checks" checkbox.

## API

| Route | Behavior |
|---|---|
| `POST /api/auth/*`, `GET /api/auth/session` | Kit session handler |
| `* /api/azion/*` | Azion API v4 as the signed-in user |
| `* /api/azion-v3/*` | Azion API v3 (`api.azionapi.net`) as the signed-in user, used for origins |
| `POST /api/probe` | Body `{ kind: "connector", id }` or `{ kind: "origin", applicationId, originKey }`, plus `external: false` to skip check-host.net. Returns `{ name, skipped, targets: [{ url, direct, external: { requestId, nodes } }] }` |
| `GET /api/switch-account/status` | `{ available, types, current: { id, name, clientId, type, parentId }, reason? }`. Available only for Console sessions (`azsid`) whose user can read a Console account list |
| `GET /api/switch-account/accounts?type=&q=&page=` | Accounts the user can enter. `type` is `clients`, `groups`, `resellers` or `brands`. Returns `{ results: [{ id, name, clientId, type, parentId }], count, page, pageSize }` |
| `GET /api/switch-account/nested?page=` | Accounts nested under the current account, same shape |
| `POST /api/switch-account/switch` | Body `{ id }`. Same-origin JSON only. Switches the Console session and keeps the last `azsid` Console sets. Returns `{ switched, id }` |
| `POST /api/site-check` | Body `{ workloadId, dns }`. `dns: false` skips dns.google. Returns `{ domains: [{ host, dns: { state, target } \| null, http: { status, headers } \| { status: 0, tls, reason } }], skipped }` |
| `GET /api/probe/external?id=` | Polls a check-host.net request. Returns `{ done, nodes: [{ node, state: open\|closed\|pending, detail }] }` |

## Switch account

Users who can enter other accounts (Azion staff, and customer users of brand, reseller and group accounts) switch from "Switch account" in the user menu, under the account block as in Azion Console, or from the page actions. The picker has two tabs:

* **This account**: the current account, the accounts nested under it (API v4 `/iam/accounts`, which lists the children of the current account) and "Up to parent account" (`parent_id`). A group user walks down into a client and back up.
* **All accounts**: the Console list of every account the user can reach, by type (only the types Console lets the user read) and with search.

Eligibility is the Console list itself: a user who can read at least one list type can switch. `client_id` cannot decide it, because SSO returns the `client_id` of the account the session is in. The check runs at sign-in: the Function wraps the kit session handler, so a successful `POST /api/auth/login`, `/mfa`, `/token` or `/azsid` answer carries `switchAccount: { available, types, current, reason?, atLogin }` (about 1.5 to 2 s more at sign-in, each call capped at 4 s, failing closed). `GET /api/auth/session` is not decorated, so a page load never waits on Console; the page asks `/api/switch-account/status` in the background. When the session lands in a brand, reseller or group account at sign-in, the picker opens right away. The menu item explains why switching is unavailable, and checks again when the last answer was a Console outage.

Only Console sessions (`azsid`) can switch: the Console endpoint authenticates only with `azsid`. Email and password or Personal token sign-ins get `reason: console_session_required`.

Console behavior this relies on, checked live in December 2026: the Console list depends on the user, not on the current account, and has no parent filter; list ids are account ids; a switch moves the session server side (the old `azsid` follows the new account) and sends two `Set-Cookie: azsid` lines (the second for 14 days); the `account_type` in the switch answer is not the target type.

Security: the Function never forwards a path or parameter name from the browser. The account type is an allowlist, the id must be numeric, search is at most 100 printable characters and URL-encoded, and only `id`, `name`, `client_id`, type and `parent_id` reach the browser. The switch requires a JSON body from the same origin (`Origin` and `Sec-Fetch-Site`). Of the cookies Console sets, only the last valid `azsid` is kept, host-only, `HttpOnly`, `Secure`, `SameSite=Lax`, with the kit lifetime of 8 hours. Upstream redirects are never followed and count as an expired session. Eligibility is cached per session (hashed) for 5 minutes, except outages; the current account is never cached.

## Storage

| Key | Content |
|---|---|
| `sec-checks.v1.account.<accountId>` | `{ targets: { [workloadId]: { name, domains, scans: [{ at, summary, findings, links, external, static }] } }, static: { [workloadId]: boolean } }`, last 30 scans per workload. `static` holds only the user's overrides of the name guess |
| `sec-checks.v1.settings` | `{ external }` |

The diff between two scans compares open risks by `key` (`<check id>\|<resource type>:<resource id>`).

## Scan progress

While a scan runs, a progress panel above the table lists each workload (queued, running, done or failed) with a progress bar. Each workload expands into its steps: workload settings, certificate, deployment, firewall modules, firewall rules, each WAF, Bot Manager, application rules, each connector, each origin probe, the v3 origins and the domains. A step shows what it read (log lines) and the result of every check it ran, as soon as it finishes. Origin probes log the Azion-side result and the check-host.net nodes as they answer. A step that fails records an inconclusive `SCAN-ERROR` and the scan continues. A `401` stops the run.

## Report

The Report tab (also in the drawer and the user menu) opens the report at `#report`, in the page. It covers the selected workloads, the drawer workload, or every scanned workload when none is selected. It shows the executive summary (score gauge, open risks by severity, "Fix first", risks by control, average score over time, domain table) and, per workload, control tiles, score evolution, changes since the previous scan, open risks with recommendations, inconclusive checks, passed controls and checks not applicable to static content. "Print" uses the browser print dialog with the light theme.

## Deploy

Live at <https://sec-check.azion.app> (map domain `https://wjv6wsvlng4.map.azionedge.net`). `azion/azion.json` holds the resource ids, so keep it with the project. Deleting it makes the next deploy create a second set of resources.

| Resource | Name |
|---|---|
| Storage bucket | `sec-checks` |
| Connector | `sec-checks-site` |
| Function | `sec-checks-api` |
| Application | `sec-checks` |
| Workload | `sec-checks`, domain `sec-check.azion.app` |

`npm run deploy` rotates the storage prefix, uploads `public/`, updates the Function and rules, then purges both domains.

## Commands

```sh
npm install
npm run dev        # http://localhost:8787, PORT to change
npm test           # unit tests, offline (fake Azion upstreams)
npm run deploy     # see the azion-community-deploy skill for the first deploy
```

Locally the direct probe runs from your machine, not from Azion. Deploy to test it from Azion infrastructure.

## License

[MIT](LICENSE). Fork, change and redistribute freely, keeping the copyright notice.

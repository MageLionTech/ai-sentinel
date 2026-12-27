<!--
Copyright (c) 2026-present Rubén García Rodela
Licensed under the Open Software License version 3.0
SPDX-License-Identifier: OSL-3.0
-->

# Alert examples

**Languages:** English | [Español](es/EJEMPLOS_ALERTAS.md)

Generic alerts that make sense in almost any Magento / Adobe Commerce store, written for **New Relic** (NRQL),
**Grafana** (Loki / LogQL) and **Kibana** (Elasticsearch query rule). They are a starting point: adapt the field
names to the project's logs and tune the thresholds with a few days of real traffic.

**Index:**

- [How to write alerts for AiSentinel](#how-to-write-alerts-for-aisentinel)
- [Field names](#field-names)
- [Summary](#summary)
- [1. Request flood from one IP (layer 7 DDoS)](#1-request-flood-from-one-ip-layer-7-ddos)
- [2. Probing for secrets and configuration files](#2-probing-for-secrets-and-configuration-files)
- [3. Scanning for other platforms and admin tools](#3-scanning-for-other-platforms-and-admin-tools)
- [4. Exploit patterns in the URL](#4-exploit-patterns-in-the-url)
- [5. Known scanner user agents](#5-known-scanner-user-agents)
- [6. High ratio of 404s from one IP](#6-high-ratio-of-404s-from-one-ip)
- [7. Login brute force and credential stuffing](#7-login-brute-force-and-credential-stuffing)
- [8. Card testing at checkout](#8-card-testing-at-checkout)
- [9. Catalog scraping through REST / GraphQL](#9-catalog-scraping-through-rest--graphql)
- [Business context](#business-context)
- [Testing the alerts](#testing-the-alerts)

---

## How to write alerts for AiSentinel

The module can only judge what the alert carries. An alert that says "IP x made 200 requests" without saying
_what_ it requested is rated "suspicious" at best and is never blocked automatically. So:

- **One alert per IP.** Group the query by the client IP (New Relic `FACET client_ip`; Grafana `sum by (client_ip,
  ...)` and a notification policy grouped by `alertname` and `client_ip`; Kibana _Group by_ top `client.ip`). An
  alert that mixes many IPs is harder to analyse and to close.
- **Carry the evidence.** Besides the IP, include the URLs (without the query string when it is random), the HTTP
  status and the user agent: New Relic through the `ipProfile` / `ipTopUrls` enrichments, Grafana as series labels
  (`uri`, `status`, `user_agent`), Kibana through the documents in `context.hits`. The rules (`UrlPatternRule`,
  `UserAgentRule`, `ErrorRatioRule`) and the AI work on those.
- **Set the priority** (New Relic priority, Grafana `priority` label, Kibana rule tag): it is the base level of
  the alert and the automatic block requires a minimum severity.
- **Limit the cardinality.** Flood alerts can produce thousands of distinct URLs: keep the top ones per IP (e.g.
  `topk` in LogQL, `LIMIT` in NRQL) and strip cache-busting query strings, or the notification is truncated.
- **Decide which alerts may block.** Evidence of an attack (probing, exploit patterns, scanners) is a good
  candidate for automatic blocking. Volume, 404 ratio or scraping alone can also be legitimate: notify, review
  and only let them block when the business context says that traffic is never legitimate.

## Field names

The examples use these names; replace them with the project's ones.

| Data        | New Relic (`Log`, CDN logs) | Loki (nginx JSON log)  | Elasticsearch (ECS)          |
| ----------- | --------------------------- | ---------------------- | ---------------------------- |
| Client IP   | `client_ip`                 | `client_ip`            | `client.ip`                  |
| URL         | `url`                       | `uri`                  | `url.original`               |
| Method      | `request`                   | `method`               | `http.request.method`        |
| HTTP status | `status`                    | `status`               | `http.response.status_code`  |
| User agent  | `request_user_agent`        | `user_agent`           | `user_agent.original`        |

LogQL examples assume a stream such as `{job="nginx"}` with one JSON object per line, parsed with
`| json client_ip, method, uri, status, user_agent`. In LogQL, label regular expressions (`=~`) must match the
whole value, hence the `.*` at both ends.

## Summary

| #   | Alert                         | Priority | Window | Threshold (per IP)          | Automatic block            |
| --- | ----------------------------- | -------- | ------ | --------------------------- | -------------------------- |
| 1   | Request flood (layer 7 DDoS)  | HIGH     | 1 min  | > 100–600 requests          | Only with business context |
| 2   | Secrets / config probing      | CRITICAL | 5 min  | ≥ 1 request                 | Yes                        |
| 3   | Other platforms / admin tools | HIGH     | 5 min  | ≥ 3 requests                | Yes                        |
| 4   | Exploit patterns              | CRITICAL | 5 min  | ≥ 1 request                 | Yes                        |
| 5   | Scanner user agents           | HIGH     | 5 min  | ≥ 1 request                 | Yes (the IP)               |
| 6   | High 404 ratio                | MEDIUM   | 10 min | > 50 requests and > 60% 404 | No (crawlers)              |
| 7   | Login brute force             | HIGH     | 5 min  | > 20 login POSTs            | With review                |
| 8   | Card testing                  | CRITICAL | 10 min | > 5 payment attempts        | With review                |
| 9   | REST / GraphQL scraping       | MEDIUM   | 5 min  | > 300 API requests          | No                         |

The thresholds are orientative: measure the normal maximum per IP first (e.g. the 99th percentile over a week,
excluding the store's own integrations) and leave a wide margin.

## 1. Request flood from one IP (layer 7 DDoS)

Many requests from a single address in a short window, usually against dynamic pages (category, search, cart,
login) and often with a random query string to bypass the full page cache. A volumetric DDoS from thousands of
IPs is a job for the CDN / WAF rate limiting; this alert catches the single-source floods and the noisiest IPs.

**New Relic** (aggregation window 1 minute, threshold above 600 for at least 1 minute):

```sql
SELECT count(*) FROM Log WHERE client_ip IS NOT NULL FACET client_ip
```

With the `ipTopUrls` enrichment the alert carries the URLs. Without it, the AI only sees a number.

**Grafana / Loki** (instant query over 1 minute, condition `> 0`): one series per IP, path, status and user agent,
only for the IPs above the threshold. AiSentinel adds up the series of each IP, so it receives both the total
and the top URLs:

```text
topk by (client_ip) (10,
  sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
    | json client_ip, user_agent, uri, status
    | label_format uri=`{{ regexReplaceAll "\\?.*$" .uri "" }}` [1m])))
and on (client_ip)
  (sum by (client_ip) (count_over_time({job="nginx"} | json client_ip [1m])) > 100)
```

A rule that only does `sum by (client_ip)` works as an alert but gives the AI no URLs nor user agent: it is rated
"suspicious" and not blocked.

**Kibana** (Elasticsearch query rule, _Group by_ top 10 `client.ip`, `WHEN count() IS ABOVE 600 FOR THE LAST 1
minute`, size 100 limited to the fields of the table above):

```json
{ "query": { "match_all": {} } }
```

**Automatic block**: volume is not evidence of an attack by itself (crawlers, shared NAT, load tests). The AI
rates it "malicious" only if the [business context](#business-context) says that this volume is never legitimate.

## 2. Probing for secrets and configuration files

Requests for files that never exist in a healthy store and only an attacker asks for: `.env`, `.git/`, `.aws/`,
`.ssh/`, `app/etc/env.php`, `app/etc/local.xml` (Magento 1), `wp-config.php`, `phpinfo.php`, database dumps and
backups. A single request is enough.

**New Relic** (window 5 minutes, threshold above 0):

```sql
SELECT count(*) FROM Log
WHERE url LIKE '%/.env%' OR url LIKE '%/.git/%' OR url LIKE '%/.aws/%' OR url LIKE '%/.ssh/%'
   OR url LIKE '%/app/etc/env.php%' OR url LIKE '%/app/etc/local.xml%' OR url LIKE '%wp-config.php%'
   OR url LIKE '%phpinfo.php%' OR url LIKE '%.sql' OR url LIKE '%.sql.gz' OR url LIKE '%.bak'
   OR url LIKE '%/backup%.zip' OR url LIKE '%/.DS_Store%'
FACET client_ip
```

**Grafana / Loki** (5 minutes, condition `> 0`):

```text
sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
  | json client_ip, user_agent, uri, status
  | uri =~ "(?i).*(/\\.env|/\\.git/|/\\.aws/|/\\.ssh/|/\\.ds_store|app/etc/env\\.php|app/etc/local\\.xml|wp-config\\.php|phpinfo\\.php|\\.sql(\\.gz)?$|\\.bak$|/backup.*\\.zip$).*"
  [5m]))
```

**Kibana** (Group by top 10 `client.ip`, `IS ABOVE 0 FOR THE LAST 5 minutes`):

```json
{
  "query": {
    "bool": {
      "filter": [
        {
          "regexp": {
            "url.original": {
              "value": ".*(/\\.env|/\\.git/|/\\.aws/|/\\.ssh/|app/etc/env\\.php|app/etc/local\\.xml|wp-config\\.php|phpinfo\\.php|\\.sql|\\.bak).*",
              "case_insensitive": true
            }
          }
        }
      ]
    }
  }
}
```

**Automatic block**: yes. It is the clearest evidence there is; the default `UrlPatternRule` also recognises these
paths and the rule blocks (paths) can stop them for everybody.

## 3. Scanning for other platforms and admin tools

WordPress, Joomla, phpMyAdmin, Magento 1 tools, Spring actuators... A Magento 2 store never serves them, so
whoever asks for several of them is running a scanner.

**New Relic** (5 minutes, threshold above 2):

```sql
SELECT count(*) FROM Log
WHERE url LIKE '%/wp-admin%' OR url LIKE '%/wp-login.php%' OR url LIKE '%/xmlrpc.php%' OR url LIKE '%/wp-content/%'
   OR url LIKE '%/phpmyadmin%' OR url LIKE '%/pma/%' OR url LIKE '%/adminer%' OR url LIKE '%/magmi%'
   OR url LIKE '%/downloader/%' OR url LIKE '%/cgi-bin/%' OR url LIKE '%/actuator%' OR url LIKE '%/vendor/phpunit/%'
   OR url LIKE '%/administrator/index.php%' OR url LIKE '%/HNAP1%' OR url LIKE '%/boaform/%'
FACET client_ip
```

**Grafana / Loki** (5 minutes, condition `> 2`):

```text
sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
  | json client_ip, user_agent, uri, status
  | uri =~ "(?i).*(/wp-admin|/wp-login\\.php|/xmlrpc\\.php|/wp-content/|/phpmyadmin|/pma/|/adminer|/magmi|/downloader/|/cgi-bin/|/actuator|/vendor/phpunit/|/administrator/index\\.php|/hnap1|/boaform/).*"
  [5m]))
```

**Kibana**: the same `regexp` on `url.original` as in example 2 with these paths, threshold `IS ABOVE 2`.

**Automatic block**: yes. If the store does have one of these paths (a blog in `/wp-content/`, for example),
remove it from the list.

## 4. Exploit patterns in the URL

SQL injection, XSS, path traversal, Log4Shell, template or command injection in the URL or the query string.

**New Relic** (5 minutes, threshold above 0):

```sql
SELECT count(*) FROM Log
WHERE url RLIKE r'(?i).*(union(%20|\+|\s)+select|sleep\(|benchmark\(|%27(%20|\+)or(%20|\+)|<script|%3cscript|javascript:|\.\./|%2e%2e%2f|\$\{jndi:|%24%7bjndi|/etc/passwd|\{\{.*\}\}|;wget|;curl).*'
FACET client_ip
```

**Grafana / Loki** (5 minutes, condition `> 0`):

```text
sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
  | json client_ip, user_agent, uri, status
  | uri =~ "(?i).*(union(%20|\\+|\\s)+select|sleep\\(|benchmark\\(|%27(%20|\\+)or(%20|\\+)|<script|%3cscript|javascript:|\\.\\./|%2e%2e%2f|\\$\\{jndi:|%24%7bjndi|/etc/passwd|;wget|;curl).*"
  [5m]))
```

**Kibana**: `regexp` on `url.original` with the same alternatives (in Lucene regexp syntax `\\(`, `\\$`...), or a
`query_string` on a `wildcard`-type field, threshold `IS ABOVE 0`.

**Automatic block**: yes. Watch out for false positives in search terms (`/catalogsearch/result/?q=...`):
exclude the search path if the store's customers can type those words.

## 5. Known scanner user agents

Tools that announce themselves: `sqlmap`, `nikto`, `nuclei`, `wpscan`, `masscan`, `zgrab`, `gobuster`,
`dirbuster`, `ffuf`, `nmap`, `acunetix`, `netsparker`, `jorgee`, `fuzz faster`. Generic HTTP clients
(`curl`, `python-requests`, `Go-http-client`) are not on the list: they may be the store's own integrations.

**New Relic** (5 minutes, threshold above 0):

```sql
SELECT count(*) FROM Log
WHERE request_user_agent RLIKE r'(?i).*(sqlmap|nikto|nuclei|wpscan|masscan|zgrab|gobuster|dirbuster|ffuf|nmap|acunetix|netsparker|jorgee|fuzz faster).*'
FACET client_ip, request_user_agent
```

**Grafana / Loki** (5 minutes, condition `> 0`):

```text
sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
  | json client_ip, user_agent, uri, status
  | user_agent =~ "(?i).*(sqlmap|nikto|nuclei|wpscan|masscan|zgrab|gobuster|dirbuster|ffuf|nmap|acunetix|netsparker|jorgee|fuzz faster).*"
  [5m]))
```

**Kibana**: `regexp` (or `wildcard` with `case_insensitive`) on `user_agent.original`, threshold `IS ABOVE 0`.

**Automatic block**: the IP, yes. The user agent can also be blocked as a rule (on backends that support rule
blocks), but never automatically: the module only proposes it.

## 6. High ratio of 404s from one IP

Content enumeration: many requests and most of them non-existent. Search engines that still crawl deleted
products produce the same pattern, so this alert is **for review**, not for blocking.

**New Relic** (10 minutes, threshold above 60):

```sql
SELECT percentage(count(*), WHERE status = 404) FROM Log
WHERE client_ip IS NOT NULL FACET client_ip HAVING count(*) > 50
```

If the account does not support `HAVING` in alert conditions, use a NRQL condition with the percentage and add
the minimum volume as a second condition, or rely on the `ErrorRatioRule` of the module (minimum requests and
percentage are configurable).

**Grafana / Loki** (10 minutes, condition `> 0`): the 404 series of the IPs with more than 50 requests and more
than 60% of 404s:

```text
sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
  | json client_ip, user_agent, uri, status | status = "404" [10m]))
and on (client_ip)
(
  (sum by (client_ip) (count_over_time({job="nginx"} | json client_ip, status | status = "404" [10m]))
   / sum by (client_ip) (count_over_time({job="nginx"} | json client_ip [10m])) > 0.6)
  and on (client_ip)
  (sum by (client_ip) (count_over_time({job="nginx"} | json client_ip [10m])) > 50)
)
```

**Kibana**: two rules are simpler than a ratio: one for `http.response.status_code: 404` grouped by `client.ip`
above 50 in 10 minutes, with the module's `ErrorRatioRule` deciding on the ratio with the documents it receives.

**Automatic block**: no. Leave it as a notification and, if the IP also probes secrets or exploits, examples 2
and 4 will block it.

## 7. Login brute force and credential stuffing

Many login attempts from one IP: the customer login, the admin login (its path is custom: use the project's,
here `/admin`), the REST token endpoints and the GraphQL `generateCustomerToken` mutation (the body is not in the
access log: count POSTs to `/graphql`).

**New Relic** (5 minutes, threshold above 20):

```sql
SELECT count(*) FROM Log
WHERE request LIKE 'POST%'
  AND (url LIKE '%/customer/account/loginPost%' OR url LIKE '/admin/%' OR url LIKE '%/V1/integration/%/token%'
       OR url LIKE '%/graphql%')
FACET client_ip
```

**Grafana / Loki** (5 minutes, condition `> 20`):

```text
sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
  | json client_ip, method, user_agent, uri, status
  | method = "POST"
  | uri =~ "(?i).*(/customer/account/loginpost|^/admin/|/v1/integration/(admin|customer)/token|/graphql).*"
  | label_format uri=`{{ regexReplaceAll "\\?.*$" .uri "" }}`
  [5m]))
```

**Kibana**: `http.request.method: POST` and `url.path` among those paths, grouped by `client.ip`, above 20 in 5
minutes.

**Automatic block**: with review. An office or a B2B customer behind one NAT can exceed it; the business context
should say whether that is possible. The admin, in any case, should be restricted by IP.

## 8. Card testing at checkout

Bots that validate stolen cards: many payment attempts from one IP, usually as a guest and with many failures.

**New Relic** (10 minutes, threshold above 5):

```sql
SELECT count(*) FROM Log
WHERE request LIKE 'POST%'
  AND (url LIKE '%/payment-information%' OR url LIKE '%/V1/guest-carts/%/order%' OR url LIKE '%/V1/carts/mine/order%')
FACET client_ip
```

**Grafana / Loki** (10 minutes, condition `> 5`):

```text
sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
  | json client_ip, method, user_agent, uri, status
  | method = "POST"
  | uri =~ "(?i).*(/payment-information|/v1/guest-carts/.*/order|/v1/carts/mine/order).*"
  | label_format uri=`{{ regexReplaceAll "/guest-carts/[^/]+/" .uri "/guest-carts/{cart}/" }}`
  [10m]))
```

The `label_format` replaces the masked cart ID with a placeholder, so all the attempts are one series.

**Kibana**: `http.request.method: POST` and `url.path` matching those endpoints, grouped by `client.ip`, above 5
in 10 minutes.

**Automatic block**: with review (and the payment provider's fraud tools first). The business context can state
how many orders a real customer places in 10 minutes.

## 9. Catalog scraping through REST / GraphQL

Competitors or aggregators downloading the catalog and prices through the API.

**New Relic** (5 minutes, threshold above 300):

```sql
SELECT count(*) FROM Log
WHERE url LIKE '%/rest/%/V1/products%' OR url LIKE '%/rest/V1/products%' OR url LIKE '%/graphql%'
FACET client_ip
```

**Grafana / Loki** (5 minutes, condition `> 0`), same pattern as example 1 restricted to the API:

```text
topk by (client_ip) (10,
  sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"}
    | json client_ip, user_agent, uri, status
    | uri =~ "(?i).*(/rest/.*/products|/graphql).*"
    | label_format uri=`{{ regexReplaceAll "\\?.*$" .uri "" }}` [5m])))
and on (client_ip)
  (sum by (client_ip) (count_over_time({job="nginx"} | json client_ip, uri | uri =~ "(?i).*(/rest/.*/products|/graphql).*" [5m])) > 300)
```

**Kibana**: `url.path` starting with `/rest/` or `/graphql`, grouped by `client.ip`, above 300 in 5 minutes.

**Automatic block**: no: the store's integrations, PWA front-ends and marketplaces use the same endpoints. Put
the legitimate ones in the business context and in _Never block_; the rest go to a rate limit.

## Business context

The AI decides with the data of the alert **and** the business context (_AI analysis → Business context_). It is
the place to say what is never legitimate in this store, so that alerts based on volume can be rated
"malicious". For example:

```text
B2C store in Spain. Expected traffic: customers browsing the catalog, search and checkout; search engines
(Googlebot, Bingbot); the ERP integration from 203.0.113.10 uses the REST API. Abuse policy: no legitimate
customer, integration or search engine exceeds 100 requests per minute from a single IP; that volume against
dynamic pages (catalog, cart, login) is a layer 7 denial-of-service attack and must be rated malicious, unless
the IP belongs to a verified search engine or a shared NAT. No customer places more than 3 orders in 10 minutes.
```

Without that last part, a flood alert is rated "suspicious" (rate limit recommended) and is not blocked
automatically: by default the module only treats evidence of an attack as malicious.

## Testing the alerts

- Use **documentation IPs** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) for the tests, and send them
  in the header the store uses for the client IP (`X-Forwarded-For`, `Fastly-Client-IP`...) only in test
  environments.
- Start the automatic block in **dry-run** and check the "Simulated" ones before going live.
- `bin/magento magelion:aisentinel:ai-analyze <id> --show-prompt` shows exactly what the AI receives for an
  alert: if it does not include URLs, status or user agent, the alert needs more labels or enrichments.
- `bin/magento magelion:aisentinel:doctor` confirms that the source, the verifier and the block backend are ready.

<!--
Copyright (c) 2026-present Rubén García Rodela
Licensed under the Open Software License version 3.0
SPDX-License-Identifier: OSL-3.0
-->

# Installation and configuration

**Index:**

- [Installation](#installation)
- [Recommended activation](#recommended-activation)
- [Configuration](#configuration)
- [Sources and webhook](#sources-and-webhook)
- [Rules and severity levels](#rules-and-severity-levels)
- [Notifications](#notifications)
- [AI analysis](#ai-analysis)
- [Mitigation guide](#mitigation-guide)
- [One-click blocking: backends](#one-click-blocking-backends)
- [Fastly: setup and one-click blocking](#fastly-setup-and-one-click-blocking)
- [nginx: setup](#nginx-setup)
- [Cloudflare: setup](#cloudflare-setup)
- [Automatic blocking](#automatic-blocking)
- [Local testing](#local-testing)
- [Validation in a real environment](#validation-in-a-real-environment)

---

## Installation

1. Install the module with Composer from [Packagist](https://packagist.org/packages/magelion/ai-sentinel) and enable
   it. The [`magelion/ai-sentinel`](https://packagist.org/packages/magelion/ai-sentinel) package declares the
   [`magelion/admin`](https://packagist.org/packages/magelion/admin) dependency (`MageLion_Admin`), so Composer
   installs both. Run from the Magento root:
    ```bash
    composer require magelion/ai-sentinel
    bin/magento module:enable MageLion_Admin MageLion_AiSentinel
    bin/magento setup:upgrade
    bin/magento cache:flush
    ```
2. Check that Magento's cron is active and that the consumer of the `magelion.aisentinel.event.process` queue
   is launched (in Adobe Commerce Cloud, with `CRON_CONSUMERS_RUNNER`).
3. Configuration is under _Stores → Configuration → MAGELION EXTENSIONS → AI Sentinel_, global scope only:
   the module protects the entire installation (the edge sits in front of all stores).

Everything comes **disabled** by default: the webhook responds 403 until the module and a source with its
secret are enabled.

## Recommended activation

Step by step, validating each one before the next. `bin/magento magelion:aisentinel:doctor` summarizes at any
moment what is ready, what needs configuring and what the environment does not support (`--offline` skips the
calls to the AI provider and the CDN; `--format=json` for scripts and monitoring):

1. **Ingestion**: enable the module and the source, configure the webhook in the monitoring tool and
   check that alerts arrive and are normalized correctly (the alert record).
2. **Rules and emails**: adjust levels, rules and per-condition settings, and enable notifications.
3. **AI**: configure the provider, review the verdicts alongside the rules for a few days and adjust the
   business context.
4. **Mitigation guide**: choose the project's edge platform.
5. **One-click blocking**: choose the backend (Fastly, nginx or Cloudflare), set it up, check it with
   `magelion:aisentinel:block:check` and test with documentation IPs.
6. **Automatic blocking**: first in **dry-run** for days, reviewing the "Simulated" ones; then for real, with
   the verification for the enabled source (New Relic, Loki or Elasticsearch).

## Configuration

| Group | Field | Default |
| --- | --- | --- |
| General | Enabled | No |
| General | Maximum events accepted per minute, per source (0 = no limit) | 60 |
| General | Header with the client IP (empty = connection IP) | — |
| General | Maximum alerts processed inline at once (0 = all to the queue) | 4 |
| Processing | Process each alert as soon as it is received | Yes |
| Source: New Relic / Grafana / Kibana / generic JSON | Enabled | No |
| Source | Authentication header | `X-AiSentinel-Token` |
| Source | Shared secret (encrypted; empty = all 403) | — |
| Source | Allowed sender IPs (IPs or CIDR; optional) | — |
| Source | Maximum payload size (KB) | 256 |
| Analysis | Level by priority CRITICAL / HIGH / MEDIUM / LOW / no priority | high / medium / low / info / low |
| Analysis | Per-condition settings (`text = level`, one per line) | — |
| Analysis | Maximum level of evidence not attributed to an IP | medium |
| Analysis | Level and patterns of each rule | see [rules](#rules) |
| AI analysis | Enabled, provider, base URL, model, API key (encrypted) | No, OpenAI-compatible, —, —, — |
| AI analysis | Structured output (OpenAI-compatible) | Strict JSON schema |
| AI analysis | Maximum time / response tokens / temperature | 30 s / 1500 / 0 |
| AI analysis | Minimum severity to analyze | medium |
| AI analysis | Maximum calls / tokens per hour (0 = no limit) | 30 / 300000 |
| AI analysis | IP addresses sent to the provider | network prefix only |
| AI analysis | Business context | — |
| Mitigation guide | Enabled / edge platform | Yes / Fastly |
| Mitigation guide | Minimum severity to propose a block (without AI) | high |
| Mitigation guide | Review blocks after (days) | 30 |
| Mitigation guide | Fastly ACLs and dictionary, nginx file, Varnish ACL, AWS IP set, "other" notes | `magelion_blocklist`, `magelion_allowlist`, `magelion_block_rules`... |
| One-click blocking | Enabled / block backend (`fastly`, `nginx`, `cloudflare` or one from an extension module) | No / `fastly` |
| One-click blocking | Default / maximum duration, warn of recent orders | 24 h / 90 days / 90 |
| Fastly blocking | Credentials (`Fastly_Cdn`'s or own: service and encrypted token) | `Fastly_Cdn`'s |
| Fastly blocking | API URL (only for a test double) | `https://api.fastly.com` |
| Fastly blocking | Path rules VCL snippet (dynamic) | `magelion_path_rules` |
| nginx blocking | Blocklist file / maximum reload delay (s) | `var/aisentinel/nginx-blocklist.conf` / 60 |
| nginx blocking | Allowlist file / path rules file | `var/aisentinel/nginx-allowlist.conf` / `var/aisentinel/nginx-path-rules.conf` |
| Cloudflare blocking | Account ID, zone ID, API token (encrypted), list name, API URL | —, —, —, `aisentinel_blocklist`, `https://api.cloudflare.com/client/v4` |
| Cloudflare blocking | Allowlist IP list name | `aisentinel_allowlist` |
| Path rules | Enabled | No |
| Automatic blocking | Enabled / mode | No / dry-run |
| Automatic blocking | Minimum IP severity / minimum AI confidence | critical / 0.9 |
| Automatic blocking | Require the AI to recommend blocking | No |
| Automatic blocking | Circuit breaker (automatic blocks per hour) | 10 |
| Automatic blocking | Duration by recurrence (hours) | 24,168,720 |
| Automatic blocking | Also block probed paths / user agents chosen by the AI | Yes / No |
| New Relic verification | Enabled, region, account ID, user key (encrypted) | No, US, —, — |
| New Relic verification | NRQL / minimum confirmed requests | see [verification](#new-relic-verification) / 50 |
| Loki verification | Enabled, sources, URL, tenant, authentication, LogQL, minimum requests | No, `grafana,generic`, `http://loki:3100`, —, none, see [Loki](#loki-verification), 20 |
| Elasticsearch verification | Enabled, sources, URL, index, authentication, TLS, IP and timestamp fields, window, minimum | No, `kibana,generic`, —, `logs-*`, none, Yes, `client.ip`, `@timestamp`, 15 min, 20 |
| Notifications | Enabled, recipients (comma-separated), sender | No, —, general contact |
| Notifications | Action by level: info / low / medium / high / critical | nothing / digest / email / email / email |
| Notifications | Send email when an alert closes | No |
| Notifications | Maximum alert emails per hour; the rest go to the digest (0 = no limit) | 20 |
| Notifications | Digest schedule (cron, in the server's time zone) | `0 7 * * *` |
| Notifications | Alert and digest email templates | the module's |
| Retention | Events / alerts / audit (days; 0 = forever) | 90 / 365 / 365 |

Fields with structured values are validated on save (IPs, CIDR, emails, regular expressions and per-condition
settings): a typo is caught in the admin, not later.

![AI Sentinel configuration](img/admin-system-config.png)

*AI Sentinel configuration in Stores → Configuration → MAGELION EXTENSIONS → AI Sentinel.*

## Sources and webhook

| Method | URL |
| ------ | --- |
| `POST` | `https://<store domain>/aisentinel/webhook/receive/source/<code>` (`newrelic`, `grafana`, `kibana` or `generic`) |

| Code | Meaning |
| ---- | ------- |
| `202` | Saved and being processed (`{"status":"accepted","event_id":N}`) |
| `200` | That same body had already been received (`duplicate`) |
| `403` | Module or source disabled, unknown source, wrong secret or IP not allowed. Always the same body, so as not to reveal which one it is. Nothing is saved |
| `400` | The body is not a JSON object |
| `413` | Exceeds the source's maximum size |
| `429` | The maximum events per minute was exceeded (`Retry-After: 60`) |
| `500` | Unexpected error; nothing was saved and the source will retry |

- **Authentication**: the secret goes in the configured header. If its value starts with `Bearer `, the prefix is
  ignored, so _Bearer token_ authentication with the `Authorization` header also works.
- **Allowed sender IPs**: they are compared with the connection IP or, if _Header with the client IP_ is
  configured, with the one the CDN or load balancer sets in that header (in Fastly, `Fastly-Client-IP`).
  `X-Forwarded-For` is never used, because the client itself writes it. Behind a CDN without that header
  configured, the connection IP is the CDN's, not the tool's. Before filling them in, look at the _Sender IP_
  column of a real submission in _Received events_.
- **Limits**: each source has its own events-per-minute counter, there is a cap on alert emails per hour (the
  rest go to the digest; automatic-block emails are always sent) and a maximum number of alerts processed
  inline at once. They limit the damage if a secret leaks.
- **The secret**: use a custom header (`X-AiSentinel-Token`, the default one) rather than `Authorization`, which
  some proxies log; rotate it periodically and always after testing with a request inspector (change it in the
  source and in the module at the same time).
- **A notification without `state` is rejected** (it remains as a rejected event): treating a close as an open
  is exactly what must not happen.

What the module does with each notification (`outcome` of the event):

| Outcome | When | Consequences |
| ------- | ---- | ------------ |
| `opened` | First notification, open | Analysis, notification and, if applicable, actions |
| `updated` | Another open notification for an already open alert | New subjects, if any, are added and analyzed |
| `closed` | Close of an open alert | Notification only (configurable) |
| `closed_without_open` | Close of an alert whose open never arrived | Notified as if it were an open; never actions |
| `late_open` | Open that arrives after the close | Informative |
| `repeated_close` | Another close of an already closed alert | Nothing |
| `rejected` | The payload cannot be normalized | Reviewed in _Received events_ |

![Received events](img/admin-received-events.png)

*Received events: each webhook submission with its status, outcome and associated alert.*

### New Relic

1. Generate a long secret (e.g. `openssl rand -hex 32`), store it in the source and enable it.
2. In New Relic → _Alerts → Destinations_ → **Webhook**: endpoint URL with `source/newrelic` and authorization.
   _Custom headers_ with `X-AiSentinel-Token` works, or _Bearer token_, putting `Authorization` in the module's
   _Authentication header_. New Relic sends the webhook with the user agent `New Relic`; if the edge blocks
   user agents, make sure it does not cut it.
3. In the traffic alerts workflow, add a channel with that destination and this payload template:

```handlebars
{ "schema_version": "1", "issue_id":
{{json issueId}}, "trigger":
{{json triggerEvent}}, "state":
{{json state}}, "priority":
{{json priority}}, "title":
{{json annotations.title.[0]}}, "condition":
{{json accumulations.conditionName}}, "condition_id":
{{json accumulations.conditionFamilyId}}, "policy":
{{json accumulations.policyName}}, "client_ip":
{{json accumulations.tag.client_ip}}, "ja3_fingerprint":
{{json accumulations.tag.ja3_fingerprint}}, "user_agent":
{{json accumulations.tag.request_user_agent}}, "opened_at":
{{createdAt}}, "updated_at":
{{updatedAt}}, "issue_url":
{{json issuePageUrl}}, "ip_profile":
{{json ipProfile}}, "ip_top_urls":
{{json ipTopUrls}}
}
```

- **`state` is mandatory.** Use `{{ json ... }}` in all text fields, so that quotes and accents do not break the
  JSON.
- The `tag.*` are the condition facets (`FACET client_ip`, etc.). Adjust the names to those of the project's
  conditions.
- **`ipProfile` and `ipTopUrls` are workflow enrichments**, not message ones: _Alerts → Workflows →_ the
  workflow → _Enrich your data_ → _Add query_, with those names (New Relic supports 2 per workflow). Add those two
  lines to the template **only when they exist**: otherwise they come out empty or break the JSON. NRQL examples
  for CDN logs (adapt the attribute names to the project's):

```sql
-- ipProfile: traffic summary per IP
FROM Log SELECT count(*) AS 'reqs', uniqueCount(url) AS 'urls',
  percentage(count(*), WHERE status = 404) AS 'pct404',
  percentage(count(*), WHERE status = 403) AS 'pct403',
  percentage(count(*), WHERE cache_status IN ('MISS','PASS')) AS 'pctOrigin',
  latest(request_user_agent) AS 'ua', uniqueCount(request_user_agent) AS 'uas',
  latest(ja4_fingerprint) AS 'ja4', latest(geo_country_code) AS 'country'
WHERE client_ip IN {{accumulations.tag.client_ip}}
FACET client_ip SINCE 30 minutes ago LIMIT 10
```

```sql
-- ipTopUrls: URLs requested per IP (what the rules use)
FROM Log SELECT count(*)
WHERE client_ip IN {{accumulations.tag.client_ip}}
FACET client_ip, status, request, url SINCE 30 minutes ago LIMIT 30
```

- If the editor does not let you run the query with the variable, run it first with a literal IP, save and put
  the variable back.
- New Relic sends each enrichment as `{"accumulations": {...}, "result": [rows]}`; the reader accepts it, and
  also a plain list of rows. In _Send test notification_ they usually arrive empty (sample data); they are seen
  with a real issue.
- **New Relic's default template**: if you leave the one New Relic proposes (`id`, `issueUrl`,
  `impactedEntities`, `createdAt`...), the adapter also understands it and takes the IPs from `impactedEntities`
  (they arrive as `1.2.3.4_`). But it brings no enrichments: the rules find no evidence. Use the one above.
- The reader accepts lists or single values interchangeably and treats `"N/A"` and `""` as empty. If alerts are
  grouped by condition, an issue can accumulate several IPs and a close can bring IPs that were never notified;
  the module detects them. It is preferable to configure the policy with "one issue per condition and signal".

### Grafana and Kibana (native format)

- **Grafana** (`source/grafana`): Webhook contact point with the **default** body, without a template. The data
  comes from the rule's labels (`client_ip`, `user_agent`, `uri`, `status`, `priority`...) and from the evaluated
  value of the query. The resolution closes the alert (the id is the same in `firing` and `resolved`).
- **Kibana** (`source/kibana`): Webhook connector with the documented body and one "for each alert" action plus
  another on "Recovered". Designed for the _Elasticsearch query_ rule grouped by `client.ip`; it reads IPs, URLs,
  statuses and user agents from the documents (`context.hits`, ECS fields).

Configuration, Kibana body and field table: [GRAFANA_KIBANA_SOURCES.md](GRAFANA_KIBANA_SOURCES.md).

Ready-made alert conditions for New Relic, Grafana and Kibana (request floods, `.env` probing, exploit patterns,
scanners, brute force, card testing...) and how to make them carry evidence: [ALERT_EXAMPLES.md](ALERT_EXAMPLES.md).

### Generic source (Grafana, Elastic, Datadog...)

For any tool whose webhook body can be customized: it is sent to `source/generic` with **the same schema**, in
its own configuration group and with its own secret.

| Field | Required | Content |
| ----- | -------- | ------- |
| `issue_id` | Yes | Stable ID of the alert, the same on open and close (`[A-Za-z0-9._:-]`, up to 128) |
| `state` | Yes | Open: `open`, `firing`, `active`, `triggered`, `alert`, `activated`, `created`. Closed: `closed`, `resolved`, `recovered`, `ok` |
| `priority` | No | `CRITICAL`, `HIGH`, `MEDIUM` or `LOW` |
| `title`, `condition` | No | Descriptive texts (the condition supports level settings) |
| `client_ip` | Recommended | IP or list of IPs |
| `user_agent`, `ja3_fingerprint`, `ja4_fingerprint` | No | Value or list |
| `opened_at`, `updated_at` | No | Epoch (s or ms) or ISO 8601 date (`updated_at` of the close = close time) |
| `ip_profile` | No | Rows `{client_ip, reqs, pct404, pctOrigin, ua, country...}` per IP |
| `ip_top_urls` | No | Rows `{client_ip, url, status, count}`: URLs requested per IP |

Indicative examples, to be adapted to each tool's version:

- **Grafana** (webhook contact point with body template, grouping by the `client_ip` label):
    ```text
    {"issue_id": "{{ .GroupKey }}", "state": "{{ .Status }}", "priority": "HIGH",
     "title": "{{ .CommonLabels.alertname }}", "condition": "{{ .CommonLabels.alertname }}",
     "client_ip": "{{ .CommonLabels.client_ip }}"}
    ```
- **Elastic / Kibana** (webhook connector, one action on trigger and another on recovery, grouping by `client.ip`):
    ```text
    {"issue_id": "{{alert.uuid}}", "state": "active", "priority": "CRITICAL",
     "title": "{{rule.name}}", "condition": "{{rule.name}}", "client_ip": "{{alert.id}}"}
    ```
    and in the recovery action, `"state": "recovered"`.

## Rules and severity levels

Each alert is analyzed again in full with every notification (it is deterministic and cheap):

1. **Base level**: the one configured for the source's priority, unless a _per-condition setting_ matches the
   condition name (e.g. `High volume = low`), which replaces it upwards or downwards.
2. **Rules**: each rule that finds evidence raises the level to its own. They never lower it or block anything by
   themselves.
3. **Per subject**: each IP has its own level. Evidence for an IP only raises that IP. Evidence that the source
   does not attribute to any IP (URL lists for all traffic) raises the alert to at most the configured level
   (medium by default), because it may be from another client. If the alert has a single IP, that evidence also
   counts for it.

### Rules

| Rule | Default level | What it looks for |
| ---- | ------------- | ----------------- |
| Secret or configuration files (`secret_probe`) | critical | `.env` on any path, `service-account.json`, `*-key.json`, `.git/`, `app/etc/env.php`, `phpinfo.php`, DB dumps... |
| Webshells or exploits (`webshell_probe`) | critical | Hexadecimal-named PHP, known webshell names, `eval-stdin.php`, `../../` |
| Other platforms (`foreign_cms_probe`) | high | WordPress paths and parameters (`wp-*`, `?page_id=`, `rest_route=`), PrestaShop, Joomla, phpMyAdmin |
| Library or empty user agent (`library_user_agent`) | medium | `python-requests`, `curl`, `Go-http-client`... or no user agent |
| High 404 percentage (`error_ratio`) | medium | IP with ≥ 80% 404s over ≥ 100 requests |

Patterns are editable regular expressions (one per line, no delimiters, case-insensitive; `#` for comments).
Each rule can be disabled. After changing rules or levels, recalculate the stored alerts (does not send emails):

```bash
bin/magento magelion:aisentinel:analyze --all
```

![Rule findings](img/admin-alert-detail-findings.png)

*Rule findings in the alert record (`Library or empty user agent`, medium level).*

## Notifications

The action for each level is **nothing** (logging only), **digest** (scheduled email) or **email immediately**.
All emails go to the same recipient list and link to the admin record: they never carry links that act on their
own.

| Situation | Email |
| --------- | ----- |
| New alert with email level | "New alert" |
| Close without a prior open, with email level | As if it were an open, even if the close email is disabled |
| Already notified alert that rises in level, or a new IP appears with email level | "Alert updated" |
| Close that brings IPs nobody was notified about, with email level | "Alert closed with subjects that were never notified" |
| Close of an alert that was notified | Only with _Send email when an alert closes_ = Yes |
| New alert with digest level | Goes to the next digest |
| Real automatic block | Always, with "BLOCKED" in the subject |

An identical or repeated notification generates no emails. If sending fails, it is retried with the rescue cron
up to 3 times; the notification status can be seen in the record. Emails are sent with Magento's mail transport,
in the global scope and in its language. The _AI Sentinel Alert_ and _AI Sentinel Digest_ templates are
customized in _Marketing → Email Templates_. With AI and the mitigation guide enabled, the email includes the
analysis and how to mitigate it.

![Alert email](img/mailhog-email.png)

*Alert email captured with MailHog: summary, subjects, findings, automatic block and AI analysis.*

## AI analysis

After the rules and before the email, an LLM gives a verdict per subject: `malicious`, `suspicious`, `legitimate`
or `unknown`, with confidence, reasons, recommended action, scope and mitigation type. **It never changes the
level or the decision to send emails.** Its verdict is only used by the mitigation guide (mitigation type) and
automatic blocking.

- **When**: on open, updates and closes without an open, if the level reaches the minimum. If the data has not
  changed since the last valid analysis, it is not called again.
- **Providers**: OpenAI-compatible (OpenAI, LiteLLM, Azure, vLLM...), with strict JSON schema, JSON mode or schema
  described in the prompt; and Anthropic, with a forced tool. Redirects are not followed.
- **Validation**: the response is validated in PHP. Unknown references are ignored, whatever fails validation
  becomes `unknown`, `block` is only accepted for a malicious IP and there is never a blocking scope for
  fingerprints or user agents.
- **Prompt injection**: instructions (and the _business context_, which is trusted) go separately from the data,
  which is sent as JSON marked as untrusted. Subjects are identified by references: the AI cannot name IPs.
- **Privacy**: IPs are personal data and the provider acts as data processor. By default only the network prefix
  is sent (`/24` in IPv4, `/48` in IPv6), also inside titles and context. The full IP or only the reference can be
  sent.
- **Budget**: maximum calls and tokens per hour. The response token limit grows with the number of subjects.
  Every attempt is saved (valid, invalid, errored or skipped) with model, tokens and latency.
- **Several analyses per alert**: the last valid _official_ one (configured model) is the alert's verdict.
  _Comparisons_ with other models are saved alongside and never decide anything; the record compares them in a
  matrix.
- **Business context**: free text that the AI receives as trusted instructions. It is the lever to adapt the
  criteria to the business. For example: "high-volume AI crawlers are blocked by user agent", "clients request
  from offices behind NAT" or "our ERP connects from 198.51.100.0/24".

![AI analysis in the alert record](img/admin-alert-detail-ai.png)

*AI analysis in the alert record: official analyses per subject, verdict matrix and reasons.*

**Choosing the model**: a model _without_ extended reasoning and with structured output is advisable. Reasoning
models spend many tokens thinking, cut off the JSON with normal limits and take longer. Compare models with real
alerts:

```bash
bin/magento magelion:aisentinel:ai-analyze 41 42 43 --model=model-a,model-b --details
bin/magento magelion:aisentinel:ai-analyze 41 --show-prompt
```

## Mitigation guide

Each alert includes, in the record and in the email (up to 3 subjects), what to do with each subject on the
configured platform: **block the IP**, **block the user agent**, **block the probed paths**, **rate limit**,
**watch** or **nothing**.

- With AI, the type is chosen by the AI, which knows the platform and explains the reason and the risk. A
  `legitimate` verdict implies "nothing".
- Without AI, the rules are conservative: they only propose blocking an IP with hard evidence attributed to it
  (secrets, webshells or other platforms) and with the configured minimum level.
- Platforms: **Fastly**, **Cloudflare**, **nginx**, **Apache**, **Varnish** (own), **AWS WAF** and **other**
  (shows the administrator's notes on how blocking is done in the project). Each guide gives requirements, steps
  (screen or command), how to undo it and notes.
- The values are set by the code: the IP or CIDR come from the normalized subject. A user agent or path is only
  inserted into a snippet if its characters are safe; otherwise a placeholder is used and the reason is explained.

![Mitigation guide in the alert record](img/admin-alert-detail-mitigation.png)

*Mitigation guide in the alert record: steps for nginx, how to undo it and the current block state.*

## One-click blocking: backends

One-click, CLI and automatic blocking execute the block on the **block backend** chosen in
_Blocking (One Click) → Block Backend_. The safeguards (private ranges, the [allowlist](#allowlist), recent orders, browser user
agents, vital paths...), expiry, reconciliation, history and audit are shared; each backend only writes and deletes
its own entries and checks that they are really applied.

| Backend      | IPs                                         | Rules (bot, user agent, fingerprint, path) | Where it applies                                               | Takes effect in   |
| ------------ | ------------------------------------------- | ------------------------------------------ | -------------------------------------------------------------- | ----------------- |
| `fastly`     | Edge ACL `magelion_blocklist`               | Edge Dictionary `magelion_block_rules`     | At the edge, before the cache                                  | Seconds           |
| `nginx`      | `geo` file included by nginx                | No                                         | In nginx: not what a cache in front serves (Varnish, CDN)      | The reload (≈2 s) |
| `cloudflare` | Account IP list + WAF rule                  | No                                         | At the edge, before the cache                                  | Seconds           |

The three backends also support the [allowlist](#allowlist) (Fastly ACL `magelion_allowlist`, nginx `geo` file,
Cloudflare IP list) and the [path rules](#path-rules) (Fastly dynamic VCL snippet, nginx `map` file, Cloudflare
custom WAF rule).

- **Check**: `bin/magento magelion:aisentinel:block:check [--backend=<code>]` (read-only) says whether the backend
  is ready for IPs and for rules. In the admin, _Edge blocks → Check now_ (the button
  carries the backend's name, e.g. _Check Fastly now_). The alert record never
  calls the backend: it uses the latest check (cached 15 min). `magelion:aisentinel:fastly:check` is kept for
  compatibility.
- **Switching backends** loses nothing: each block stores where it was applied (`target`), and expiry, unblocking
  and reconciliation remove it from the backend where it is even if it is no longer the active one.
- **Rules**: with a backend that does not support them, the rule buttons are not offered and automatic blocking of
  paths and user agents is skipped (IPs are still blocked).
- **Another backend** (Akamai, AWS WAF, Apache...): it is added from an extension module without touching this one,
  see [DEVELOPMENT.md](DEVELOPMENT.md#adding-a-block-backend).

## Fastly: setup and one-click blocking

### Preparing the service (one time only)

Create in Fastly (_Stores → Configuration → Advanced → System → Full Page Cache → Fastly Configuration_, or from
the Fastly dashboard), with the names configured in the mitigation guide:

1. Edge ACL **`magelion_blocklist`**: blocked IPs (the module fills it in).
2. Edge ACL **`magelion_allowlist`**: IPs that are never blocked (ERP, offices, payment gateways, monitoring).
3. Edge Dictionary **`magelion_block_rules`**: blocking rules that are not IPs (the module fills it in).
4. VCL snippets of type `recv`, included in the module:
    - [`docs/fastly/magelion_ip_blocklist.vcl`](fastly/magelion_ip_blocklist.vcl): blocks the IPs in the ACL.
    - [`docs/fastly/magelion_block_rules.vcl`](fastly/magelion_block_rules.vcl): blocks the rules in the dictionary.
5. Only for [path rules](#path-rules): a **dynamic** VCL snippet of type `recv` named **`magelion_path_rules`**
   with the placeholder content of [`docs/fastly/magelion_path_rules.vcl`](fastly/magelion_path_rules.vcl). The
   module rewrites its content (no new version).

Creating ACLs, dictionaries and snippets generates and activates a new version of the service: **test first on
a staging service**. Afterwards, adding or removing entries from the ACLs and the dictionary does not create a
version: it takes effect in seconds. If the service does not support `tls.client.ja4`, remove that line from the
rules snippet.

### One-click blocking

With _Edge platform = Fastly_, _Blocking (One Click) = Yes_ and _Block Backend = Fastly_, each alert's record shows, in the mitigation guide:

- **Block now in Fastly** for each IP (duration, reason and button);
- **Block by rule in Fastly** for the alert's user agents, fingerprints and paths.

If it is already blocked, the panel says so and offers to unblock. In _Edge blocks_ are the history, mass
unblocking and the connection check.

| Rule (dictionary key) | Blocks | Example |
| --------------------- | ------ | ------- |
| `uatoken:<bot>` | The bot name in any version and from any IP (first product of the user agent or the one following `compatible;`) | `uatoken:gptbot` |
| `ua:<user agent>` | The exact user agent, in lowercase (`ua:` alone = no user agent) | `ua:python-httpx/0.28.1 (examplebot/1.0)` |
| `ja3:` / `ja4:` | A TLS fingerprint | `ja3:<md5>` |
| `path:<path>` | An exact path, without query string | `path:/.env` |

What is checked before each block, whether requested by the admin, the CLI or automatic blocking:

| Check | If it fails |
| ----- | ----------- |
| Credentials, active version, that the ACL (or dictionary) exists and that **the active VCL uses it** | The button is not offered and nothing is blocked: an entry that no VCL reads blocks nothing. IPs and rules are checked separately |
| Only an IP (`/32`, `/128`) or an IPv6 `/64` | Rejected |
| Private and internal ranges | Always rejected |
| The module's [allowlist](#allowlist) and Fastly's allowlist ACL | Always rejected |
| Orders from that IP in the last N days | Requires explicit confirmation |
| Browser tokens (`mozilla`, `chrome`...) or vital store paths (`/checkout`, `/customer`, `/rest`...) | Always rejected |
| Search engines and preview bots, exact browser user agent, TLS fingerprints | Requires explicit confirmation |
| There is already an active block for the same value | Not duplicated: expiry is extended |

- **It only touches its own**: each entry carries the `aisentinel:<id>` tag (ACL comment or dictionary value).
  The module never modifies or deletes anything that does not carry it.
- **Expiry** (cron every 5 min) and **reconciliation** (hourly): closes blocks whose entry was deleted by hand in
  Fastly, removes its own entries for finished blocks and only warns about unknown ones.
- **The record never calls Fastly**: it uses the latest check (cached 15 min); _Check Fastly now_ refreshes it.
- Via CLI:
    ```bash
    bin/magento magelion:aisentinel:block:check
    bin/magento magelion:aisentinel:block 192.0.2.10 --ttl=1 --reason="Test"
    bin/magento magelion:aisentinel:block --rule=uatoken:examplebot --ttl=24
    bin/magento magelion:aisentinel:block --unblock=<id>
    ```

## nginx: setup

For stores without a CDN with an API (or behind one without blocking): the module writes a file with one line
`<cidr> 1; # aisentinel:<id> alert #<n> <date>` per block, nginx loads it in a `geo` block and responds 403.
IPs only: rules (user agent, path...) require logic in nginx that cannot be written safely in a `geo` file.

1. **File**: _Blocking In nginx → Blocklist File_ (by default `var/aisentinel/nginx-blocklist.conf`, relative to
   the Magento root; it must end in `.conf`). PHP must be able to write it and nginx to read it. Lines without the
   `aisentinel:` mark (added by hand) are never touched.
2. **nginx** (`http` block, before the store's `server`):
    ```nginx
    # Behind a proxy or Varnish: trust its X-Forwarded-For (only from the internal networks).
    set_real_ip_from 10.0.0.0/8;
    set_real_ip_from 172.16.0.0/12;
    set_real_ip_from 192.168.0.0/16;
    real_ip_header X-Forwarded-For;
    real_ip_recursive on;

    geo $remote_addr $aisentinel_blocked {
        default 0;
        include /var/www/html/var/aisentinel/nginx-blocklist*.conf;
    }
    # Allowlist and path rules (1 = allowlisted addresses skip the rule, 2 = applies to everyone).
    geo $remote_addr $aisentinel_allowed {
        default 0;
        include /var/www/html/var/aisentinel/nginx-allowlist*.conf;
    }
    map $uri $aisentinel_path_blocked {
        default 0;
        include /var/www/html/var/aisentinel/nginx-path-rules*.conf;
    }
    map "$aisentinel_allowed:$aisentinel_blocked:$aisentinel_path_blocked" $aisentinel_deny {
        default 0;
        "~^0:1:" 1;     # blocked IP, not allowlisted
        "~^0:0:1$" 1;   # path rule, not allowlisted
        "~:2$" 1;       # path rule that applies to everyone
    }
    ```
   and in the `server`, before the `location` blocks:
    ```nginx
    if ($aisentinel_deny) { return 403 "Blocked by AI Sentinel\n"; }
    ```
   (With only IP blocks, `geo $aisentinel_blocked` and `if ($aisentinel_blocked)` are enough.)
   The `*` wildcard lets nginx start even if the file does not exist yet. A `return` with a body does not go
   through `error_page` (Magento would redirect it to PHP). **Without `real_ip`, behind a proxy `$remote_addr` is
   the proxy** and nothing would be blocked (or everyone would be).
3. **Reload**: something has to reload nginx when one of the files changes and, if the configuration is valid,
   touch `<file>.applied` for each one (that is how the module knows nginx loaded it). For example, a process next
   to nginx:
    ```sh
    while sleep 2; do
      s=$(stat -c '%n %i %Y %s' /var/www/html/var/aisentinel/nginx-*.conf 2>/dev/null)
      [ "$s" != "$last" ] && nginx -t -q && nginx -s reload \
        && for f in /var/www/html/var/aisentinel/nginx-*.conf; do touch "$f.applied"; done && last=$s
    done
    ```
   or a `systemd.path` / `incron` unit that runs `nginx -t && systemctl reload nginx && touch <file>.applied`. If
   the list changed and nginx does not reload it within _Maximum Reload Delay (Seconds)_ (60 s), `block:check`
   marks it as not ready and no blocks are offered. In Docker, the sample project uses an auxiliary container with
   `pid: service:nginx` that sends `HUP` to the master process.
4. **Several machines**: the file must be on shared storage (or be synchronized) and each nginx must reload it;
   any of them can touch `.applied`, so monitor all of them.
5. **Cache in front of nginx** (Varnish, CDN): what the cache serves never reaches nginx and is not blocked. To cut
   that off too, use the edge backend (Fastly, Cloudflare) or an ACL in Varnish.

## Cloudflare: setup

It blocks IPs with an **account IP list** that a zone **custom WAF rule** uses to block. IPs only (WAF rules by user
agent or path are left to the mitigation guide).

1. In Cloudflare, _Manage Account → Configurations → Lists_: create a list of type **IP** (by default
   `aisentinel_blocklist`).
2. In the zone, _Security → WAF → Custom rules_: a rule with the expression `ip.src in $aisentinel_blocklist` and the
   action **Block**, enabled. The module checks that there is an active rule that uses the list: without it, the
   list would block nothing and no blocks are offered.
3. API token with the permissions **Account → Account Filter Lists: Edit** and **Zone → Zone WAF: Read** (for the
   check), limited to that account and zone.
4. In _Blocking In Cloudflare_: account ID, zone ID, token (stored encrypted) and list name. Check it with
   `bin/magento magelion:aisentinel:block:check --backend=cloudflare`.

The entries carry the `aisentinel:<id>` mark in the comment; the other entries in the list are never touched.
Cloudflare applies list changes asynchronously: the module waits for the operation to finish before considering it
done.

For the [allowlist](#allowlist), create a second IP list (by default `aisentinel_allowlist`) and add
`and not ip.src in $aisentinel_allowlist` to the blocking rule (`block:check` and the doctor warn if it is
missing). For [path rules](#path-rules) the token also needs **Zone → Zone WAF: Edit**: the module creates and
updates its own custom rule (`ref` `aisentinel_path_rules`) and never touches the others. Regular-expression rules
use the `matches` operator, which Cloudflare only offers on paid plans (Business and Enterprise; Pro with limits),
and its regex engine has no lookarounds nor backreferences (the module refuses those rules with Cloudflare).

## Allowlist

_AI Sentinel → Allowlist_: addresses and ranges (up to `/16` in IPv4 and `/32` in IPv6) that are **never blocked**:
ERP, offices, payment gateways, monitoring. It replaces the old _Never block_ setting: on upgrade its values are
moved to the table, except ranges wider than those limits, which stay in the old setting (still honoured by the
module but not published) until split into narrower ranges and added here.

- **Add**: from the grid, from the alert record (_Allowlist_ in the block panel: "Add 1.2.3.4 to the allowlist",
  with an optional duration), from _Edge blocks_ (mass action _Unblock And Allowlist_) or with
  `bin/magento magelion:aisentinel:allowlist add <ip|cidr> --comment="ERP" [--days=30]`.
- **When added**: its active blocks (and those of addresses inside the range) are removed in every backend, the
  module refuses to block it (by hand, CLI or automatically: the alert says _skipped, it is in the allowlist_) and
  it is **published to the active backend** so the edge never blocks it either, even with entries added by other
  tools: Fastly ACL `magelion_allowlist`, nginx `geo` file `nginx-allowlist.conf` (`$aisentinel_allowed`),
  Cloudflare IP list `aisentinel_allowlist`. With a backend without allowlist support (or blocking disabled) it is
  only honoured by the module: the panel says so.
- **The table is the source of truth**: the cron (every 10 min) and _Check And Synchronize_ republish what is
  missing, remove leftovers with the `aisentinel-allow:<id>` mark, move the entries when the backend changes and
  remove the expired ones. Entries without that mark (added by hand) are never touched.
- **Caution**: an allowlisted address is never blocked, even if it attacks. Add only addresses you trust and prefer
  a duration for temporary cases.
- CLI: `bin/magento magelion:aisentinel:allowlist [list|add|remove|sync]`.

![AI Sentinel allowlist](img/admin-allowlist.png)

*Allowlist: addresses and ranges that are never blocked, published to the active backend.*

## Path rules

_AI Sentinel → Path Rules_ (enable it in _Path Rules → Enabled_): blocks requests by URL path **in the block
backend**, before they reach Magento. Typical use: probes for `.env`, `.git`, backups, `wp-login.php`,
`phpinfo.php`... that otherwise are uncached 404s that go through PHP (the same thing the VCLs written by hand do
in many projects).

| Field | Meaning |
| ----- | ------- |
| Match | **Exact path**, **Starts with** (prefix) or **Regular expression** (PCRE; with Cloudflare, its Rust syntax) |
| Path or pattern | Matched against the path, without query string (`/.env`, `/wp-`, `\.(sql\|bak\|tar\.gz)$`) |
| Except | Optional regular expression of paths never blocked by the rule (e.g. `^/\.well-known/` for hidden files) |
| Blocks | **Everyone except the allowlist** (default) or **Everyone** |
| Ignore case | Yes by default |
| Active | Only the active rules are published |

- **Published as a whole** after every change (_Save And Publish_, mass actions, _Publish Now_, saving the
  configuration) and by the cron every 10 min if the backend differs: Fastly writes the dynamic snippet
  `magelion_path_rules`, nginx the `map` file `nginx-path-rules.conf` (`$aisentinel_path_blocked`), Cloudflare its
  custom WAF rule. Each publication carries a fingerprint (`aisentinel-hash`) and the panel shows whether the
  backend has the latest one. When the backend changes, the rules are removed from the previous one.
- **Safeguards**: rules that would block the store (home, checkout, customer, cart, REST and GraphQL, static and
  media files, the admin path) are refused, as are invalid expressions or expressions the backend cannot apply.
- **Allowlist, per rule** (_Blocks_): **Everyone** for probes nobody legitimate requests (`/.env`, backups),
  allowlisted addresses included; **Everyone except the allowlist** for paths only the ERP, the offices or the
  monitoring use. Example: an ERP integration that only calls `/rest/V1/erp-orders` from its own address: allowlist
  the ERP address and add a _Starts with_ `/rest/V1/erp-orders` rule for everyone except the allowlist; anyone
  else gets a 403 at the edge. Generic API prefixes (`/rest/`, `/rest/V1/`) are refused by the safeguards: be
  specific. Both kinds can be mixed in the same set.
- Requires _Blocking (One Click) = Yes_ and a backend with support (the three included). Status in
  `block:check` and in the doctor (_Allowlist and path rules_).
- CLI:
    ```bash
    bin/magento magelion:aisentinel:path-rules list
    bin/magento magelion:aisentinel:path-rules add /.env --name="Environment files" --everyone
    bin/magento magelion:aisentinel:path-rules add /rest/V1/erp-orders --name="ERP only"
    bin/magento magelion:aisentinel:path-rules add '\.(sql|bak|tar\.gz|zip)$' --type=regex --name="Backups"
    bin/magento magelion:aisentinel:path-rules add /wp- --name="WordPress" --except='^/wp-json/my-module'
    bin/magento magelion:aisentinel:path-rules test /wp-login.php
    bin/magento magelion:aisentinel:path-rules [enable|disable|delete] <id>
    bin/magento magelion:aisentinel:path-rules publish
    ```

Suggested starting rules (review them against the store's real URLs first, with `path-rules test`):

| Name | Match | Pattern | Except |
| ---- | ----- | ------- | ------ |
| Hidden files | Regular expression | `/\.(?!well-known/)` | — |
| Backups and dumps | Regular expression | `\.(sql\|bak\|old\|orig\|swp\|tar\|tar\.gz\|tgz\|zip\|7z\|rar)$` | — |
| WordPress probes | Starts with | `/wp-` | — |
| `phpinfo` and shells | Regular expression | `/(phpinfo\|info\|test\|shell\|adminer)\.php$` | — |
| PHP files outside Magento | Regular expression | `\.php$` | `^/(index\|get\|static\|health_check)\.php$` |

The first one uses a lookahead (not valid in Cloudflare: use _Starts with_ `/.` with _Except_ `^/\.well-known/`
instead). Check the last one carefully: some extensions and payment gateways call other PHP files.

![Path rules with per-rule allowlist scope](img/admin-path-rules.png)

*Path rules: the _Blocks_ column shows each rule's scope and the panel counts both kinds.*

![Blocks scope in the path rule form](img/admin-path-rule-edit.png)

*Path rule form: _Blocks_ selects _Everyone except the allowlist_ or _Everyone_.*

## Automatic blocking

It blocks on its own on the active block backend, seconds after the alert arrives. An **IP** is blocked automatically only if
**all** of this is met:

1. The alert is open.
2. The rules rate the IP at the minimum level or higher (critical by default).
3. The last official and valid AI analysis says `malicious` with at least the minimum confidence (0.9). Without
   AI, or if it fails, nothing is blocked automatically. Optionally, it is also required to recommend `block`.
4. Its traffic does not claim to be a search engine or a preview bot.
5. **An independent verification confirms it** (see below). All webhook evidence is written by whoever knows its
   secret, so by itself it is never enough to act: an alert from a source without any active verifier
   (New Relic, Loki or Elasticsearch, depending on the source) is notified, but not blocked automatically.
6. The circuit breaker has not tripped (automatic blocks per hour, IPs and rules together).
7. The one-click block safeguards pass. Recent orders are never confirmed automatically.

**Only the address** is always blocked (`/32` or `/128`): if the AI proposes the whole `/64` network, it remains
as a suggestion for a person, because a range drags in other hosts whose orders and allowlists cannot be checked.

Additionally, optionally:

- **Paths** (enabled by default; only with a backend that supports rules, such as Fastly): paths that the hard-evidence rules attribute to an IP that meets the above go
  to the dictionary, up to 5 per alert. They slow down the same probing from any other IP. A path only counts if
  the rule's pattern matches **in the path itself**, not only in the query string: `/.env` yes;
  `/women/dresses.html?page_id=1` no, because it would block a real store page.
- **User agents** (disabled by default): only if the AI expressly chooses to block the user agent of an IP that
  meets the above (verification included), with a `malicious` or `suspicious` verdict, the minimum confidence and
  the alert at the minimum level. **Only the bot name** is blocked, and only if it has one: never an exact user
  agent, a browser, a search engine or the name of an HTTP library (`python-requests`, `guzzlehttp`, `okhttp`...),
  which legitimate integrations may use. Everything else is left to a person. Useful for aggressive crawlers
  that rotate IPs, together with a _business context_ that indicates it.

TLS fingerprints and empty user agent are never blocked automatically. In short: **without certainty, no block;
it warns**, and the person decides with the admin button or by following the mitigation guide.

- **Dry-run first** (default): records what would have been blocked (state _Simulated_ in _Edge blocks_) without
  touching the backend, even with one-click blocking disabled.
- **Duration by recurrence**: 24 h, 7 days and 30 days (configurable).
- **Every decision is recorded** in the subject or in the alert (blocked, simulated, already blocked or not
  blocked, with the reason), in the record and in the audit.
- **Every real block is notified by email**, even if the alert had already been notified. Keep notifications
  enabled.

![Alert subjects and automatic blocking](img/admin-alert-detail.png)

*Subjects and automatic block decision in the alert record: nginx block active until the expiry time.*

![Edge blocks](img/admin-edge-blocks.png)

*Edge blocks: history of real and simulated blocks, with origin, expiry and associated alert.*

![Audit log](img/admin-audit.png)

*Audit log: alert opening, severity and AI analyses, automatic block and notification.*

### New Relic verification

Before automatically blocking an IP from a New Relic alert, it queries NerdGraph with an NRQL that returns a
number (by default `SELECT count(*) FROM Log WHERE client_ip = {ip} SINCE 30 minutes ago`, with `{ip}` replaced
by the validated address in quotes). If New Relic does not confirm the minimum number of requests, the block is
left to a person: it protects against a forged webhook if the secret were leaked. **It fails closed**, so an error
or timeout also leaves it to a person. It needs the account ID, the region and a read-only user key (NRAK). It
does not intervene in alerts from other sources: for them there are the Loki and Elasticsearch / OpenSearch
verifications (below); a source without any active verifier is not blocked automatically (see
[DEVELOPMENT.md](DEVELOPMENT.md#adding-an-automatic-block-verifier)).

### Loki verification

For alerts from the selected sources (by default `grafana` and `generic`), before automatically blocking an IP it
counts its requests in Grafana Loki with an instant LogQL query (`GET /loki/api/v1/query`) that must return a
number; if it returns several series, they are added up. By default
`sum(count_over_time({job="nginx"} | json client_ip | client_ip="{ip}" [15m]))`: `{ip}` is replaced by the
validated address (canonical IPv4 or IPv6) escaped for a LogQL string, so it must go **in double quotes**. Adapt the
stream selector and the field to the real logs (e.g. `| logfmt`, `| pattern`, another `job`). If Loki shows fewer
than the minimum number of requests (20 by default), the block is left to a person. **It fails closed**: an error,
a timeout (10 s) or a query that does not return a number (e.g. a log query without `count_over_time`) also leave
it to a person, with the reason in the record.

- **URL**: Loki base URL (`http://loki:3100`), http or https, without credentials in the URL. Redirects are not
  followed.
- **Tenant**: `X-Scope-OrgID` header, only for multi-tenant Loki.
- **Authentication**: none, basic (user and password, e.g. Grafana Cloud: user ID + token) or Bearer token. The
  credentials are stored encrypted; use read-only ones.
- **The log's IP field must be the real client IP**: behind a proxy, with `real_ip` in nginx (see
  [nginx: setup](#nginx-setup)) and `$remote_addr` in the log, or the field set by the CDN.

### Elasticsearch / OpenSearch verification

For alerts from the selected sources (by default `kibana` and `generic`), it counts with `POST /<index>/_count` the
documents of the index pattern (by default `logs-*`) whose IP field (by default `client.ip`) is the address and
whose timestamp field (by default `@timestamp`) is within the last minutes (by default 15):

    {"query": {"bool": {"filter": [
        {"term": {"client.ip": "<ip>"}},
        {"range": {"@timestamp": {"gte": "now-15m"}}}
    ]}}}

It works with Elasticsearch 7, 8 and 9 and with OpenSearch. The IP field must be of type `ip` (recommended: it
supports IPv6 in any notation) or `keyword`, **not** `text`. With fewer than the minimum number of requests (20), or
if the query fails (specific index that does not exist, failed shards, credentials, TLS, timeout), the block is left
to a person.

- **Authentication**: none, API key (the encoded form, sent as `Authorization: ApiKey …`) or basic. Create an API
  key or a user with the `read` privilege only on the index pattern.
- **Verify TLS certificate**: enabled by default; disable it only with self-signed certificates on a trusted
  network.
- The pattern supports indices, data streams, aliases, wildcards, comma-separated lists and exclusions (`-old-*`);
  it does not support `/`, `?`, `#` or `..`.

If several verifications apply to the same alert (e.g. Loki and Elasticsearch for `generic`), **all** of them must
confirm.

### Immediate processing

With _Process each alert as soon as it is received_ (enabled by default), the webhook responds to the source and
processes the alert in the same request (`fastcgi_finish_request`, PHP-FPM): the source receives the 202 in
milliseconds and the full follow-up (rules, AI, blocking and email) finishes in a few seconds. Without PHP-FPM, or
with the option disabled, the queue consumer processes it when cron launches it. Each inline alert holds a
PHP-FPM worker for up to two minutes, so above _Maximum alerts processed inline at once_ (4), the rest wait for
the queue. The queue and the rescue cron remain as a safety net, and the atomic reservation of the event prevents
processing it twice.

### Disabling the module with active blocks

With the module disabled nothing runs: neither the webhook, nor the crons, nor the expiry or reconciliation of
blocks. **Blocks that were in the backend (Fastly, nginx file, Cloudflare
list) remain as they are**, even after their expiry date passes. Before disabling
it, or if it was disabled in a hurry during an incident, review and remove them manually:

1. With the module still active: _MageLion → AI Sentinel → Edge blocks_, filter by state _Active_, select all and
   use the mass action _Unblock_; or via CLI, `bin/magento magelion:aisentinel:block --unblock=<id>` for each one.
2. With the module already disabled, by hand: in Fastly, in the `magelion_blocklist` ACL and the
   `magelion_block_rules` dictionary; in nginx, in the blocklist file; in Cloudflare, in the IP list. Delete the
   entries whose comment or value contains `aisentinel:` (they are the only ones the module writes; the others are
   from others). In Fastly, adding or removing entries does not create a service version; in nginx, reload it
   afterwards.
3. When re-enabling the module, reconciliation (hourly) closes in its registry the blocks whose entry no longer
   exists, and expiry removes those still there with a past date.

## Local testing

1. Capture a real submission with a request inspector (e.g. webhook.site) and a **disposable secret**: those
   services store the headers and anyone with the URL can see them. Remove the destination afterwards.
2. Replay the body against local with curl, with the secret configured locally:
    ```bash
    curl -i -X POST 'https://<local domain>/aisentinel/webhook/receive/source/newrelic' \
      -H 'Content-Type: application/json' -H 'X-AiSentinel-Token: <local secret>' \
      --data-binary @payload.json
    ```
3. Or, without HTTP or queue, replay files directly (works with the module disabled; in that case it analyzes but
   does not send emails or call the AI). From the Magento root, set `MODULE_DIR` to the module's real path:
    ```bash
    bin/magento magelion:aisentinel:replay --sync "$MODULE_DIR"/Test/Fixture/newrelic/*.json
    ```

The fixtures in `Test/Fixture/newrelic/` use documentation IPs (RFC 5737 / RFC 3849) and cover:

- open, close and close without open (with IPv6 and an invalid value);
- an old email template;
- a payload without `state` (rejected);
- New Relic's default template;
- a test notification with empty enrichments;
- a real issue with enrichments.

The fixtures in `Test/Fixture/grafana/` and `Test/Fixture/kibana/` cover the native formats (open, close,
several alerts, truncated group and invalid payload) and are replayed with `--source=grafana` / `--source=kibana`.

To test Fastly, Cloudflare, NerdGraph or the AI provider without real services, see _Test doubles_ in
[DEVELOPMENT.md](DEVELOPMENT.md#testing).

## Validation in a real environment

What depends on external services is validated in a staging environment before production:

- [ ] **Real webhook**: open and close arrive, `403` without secret, and the sender IP that Magento sees. The edge
      does not cut the webhook.
- [ ] **Enrichments**: they arrive as rows with data in a real issue, and the rules find evidence.
- [ ] **Emails**: they arrive through the real transport, with the link to the admin record.
- [ ] **AI**: there is network egress to the provider, the privacy of network-prefix sending is validated and the
      business context is adjusted.
- [ ] **Fastly**: the snippets compile (`tls.client.ja4`, local declarations), `block:check` returns "ready", and
      blocking and unblocking is tested with documentation IPs (`192.0.2.x`) and an invented bot, checking the 403
      with `curl -A`. Also expiry and reconciliation.
- [ ] **nginx**: `block:check` returns "ready" (writable file and confirmed reload); a block with a documentation
      IP returns 403 on a non-cached URL (with `X-Forwarded-For` if there is a proxy) and the rest still return 200;
      `real_ip` picks up the real IP (`client_ip` field in the log).
- [ ] **Cloudflare**: the WAF rule uses the list, `block:check --backend=cloudflare` returns "ready", and blocking
      and unblocking is tested with a documentation IP.
- [ ] **Immediate processing**: it works behind the CDN or load balancer; it is measured with
      `curl -w "%{time_total}"`.
- [ ] **Automatic blocking**: days in dry-run reviewing the "Simulated" ones; then, a real test with an alert
      reproduced with documentation IPs.
- [ ] **Verification** (New Relic, Loki or Elasticsearch): the query returns a number with the real log fields,
      and a forged webhook with an IP without traffic is not blocked.
- [ ] **Allowlists**: complete Fastly's and the module's with the legitimate integrations that appear in alerts
      (e.g. REST calls without a user agent from an ERP).

**Other documents:**

- [Home](../README.md)
- [Development](DEVELOPMENT.md)
- [Alert examples](ALERT_EXAMPLES.md)

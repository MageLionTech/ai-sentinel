<!--
Copyright (c) 2026-present Rubén García Rodela
Licensed under the Open Software License version 3.0
SPDX-License-Identifier: OSL-3.0
-->

# Native sources: Grafana and Kibana

In addition to New Relic and the generic source, the module understands the native format of two tools. Each one
has its own URL, its own configuration group (_Source: Grafana_, _Source: Kibana_) and its own secret, with the same
fields as the rest (enabled, authentication header, secret, allowed sender IPs, maximum size).

| Source  | Webhook URL (`POST`, `application/json`)                           | Default maximum size |
| ------- | ------------------------------------------------------------------ | -------------------- |
| Grafana | `https://<store domain>/aisentinel/webhook/receive/source/grafana` | 512 KB               |
| Kibana  | `https://<store domain>/aisentinel/webhook/receive/source/kibana`  | 1024 KB              |

Both translate the notification into the generic source's schema (same validations and limits) and generate the
`ip_profile` / `ip_top_urls` rows that the rules read, so the evidence (requested URLs, requests and user agent per
IP) works the same as with New Relic.

## Grafana

**Webhook** contact point with the **default body**: no template is needed.

- **URL**: the one above. **Method**: `POST`.
- **Authentication**: _Authorization header_ with the `Bearer` scheme and the secret as the credential; in the
  module, _Authentication Header_ = `Authorization`. Or a custom header in _Extra headers_.
- **Send resolved notifications**: enabled (without _Disable resolved message_): the resolution closes the alert.
- **Max alerts**: limits the alerts per notification; the ones Grafana omits (`truncatedAlerts`) are recorded in
  the context (`truncated_alerts`). The module reads at most 100 alerts per notification.

What is read from each notification:

| Module data              | Where it comes from                                                                                          |
| ------------------------ | ------------------------------------------------------------------------------------------------------------ |
| Alert ID                 | `grafana:` + hash of `groupKey` (or of `groupLabels`) + `:` + the oldest `startsAt` in the group (epoch)     |
| State                    | `status`: `firing` = open, `resolved` = closed (without `status`, open if any alert is `firing`)             |
| Title                    | `commonAnnotations.summary`, otherwise the notification's `title` without the `[FIRING:n]` prefix, otherwise `alertname` |
| Condition / reference    | `alertname` / rule UID, taken from `generatorURL` (`/alerting/grafana/<uid>/view`)                           |
| Priority                 | `priority` or `severity` label: `critical`; `high`/`error` = HIGH; `warning`/`medium`; `info`/`low`          |
| Link                     | `generatorURL` of the first alert (http/https only)                                                          |
| Open / close             | Oldest `startsAt` / most recent `endsAt` of a resolution (`0001-01-01` is ignored)                           |
| IPs                      | Labels `client_ip`, `ip`, `src_ip`, `source_ip`, `remote_addr`, `client_address` or `clientip`               |
| User agent, JA3, JA4     | `user_agent` (`http_user_agent`, `ua`, `useragent`), `ja3` (`ja3_fingerprint`), `ja4` (`ja4_fingerprint`)    |
| Requests per IP          | Evaluated value of the query (`values`, or `valueString`), summed per IP; the condition's 0/1 values are ignored |
| URLs per IP              | `uri` label (`url`, `path`, `request_uri`) with `status` (`status_code`) and the value as the count          |
| Policy / trigger         | `grafana_folder` label / `description` annotation                                                            |

For there to be evidence per IP, the rule's query must group by those labels, e.g. in Loki:

```text
sum by (client_ip, user_agent, uri, status) (count_over_time({job="nginx"} | json client_ip, user_agent, uri, status [5m]))
```

and the notification policy must group by `alertname` and `client_ip`, so that each IP is one alert.

![Grafana alert rule](img/grafana-alert-rule.png)

*Provisioned Grafana rule firing: Loki query grouped by `client_ip`, `user_agent`, `uri` and `status`, with the
`priority=CRITICAL` and `window=5m` labels.*

**Limitation**: the ID includes the oldest `startsAt` in the group to distinguish successive incidents. If Grafana
stops including in the resolution an alert of the group that had already been resolved earlier (and was the oldest
one), the resolution arrives with a different ID and is recorded as a close without an open. Grouping by
`client_ip` (one series per group) avoids this in practice.

![Alert context from a Grafana notification](img/admin-alert-detail-context.png)

*Normalized context and received events in the alert record: `trigger`, `policy`, `ip_profile` and `ip_top_urls`
built from the Grafana notification.*

## Kibana

**Webhook** connector (`POST`, a header with the secret, e.g. `Authorization: Bearer <secret>` and in the module
_Authentication Header_ = `Authorization`) and, in the rule, one action with the **for each alert** frequency
(not _summary of alerts_) for the condition's action group and another one for **Recovered** with the same body:

```json
{"rule":{"id":"{{rule.id}}","name":"{{rule.name}}","tags":"{{rule.tags.asJSON}}","url":"{{rule.url}}"},"alert":{"id":"{{alert.id}}","uuid":"{{alert.uuid}}","actionGroup":"{{alert.actionGroup}}","actionGroupName":"{{alert.actionGroupName}}","flapping":"{{alert.flapping}}"},"date":"{{date}}","kibanaBaseUrl":"{{kibanaBaseUrl}}","context":"{{context}}"}
```

In the webhook body, Kibana escapes each variable as a JSON string value: that is why `context` and
`rule.tags.asJSON` go **in quotes** (they arrive as JSON inside a string and the module decodes them). Without
quotes the body would not be valid JSON. The triple-brace variant (`"context":{{{context}}}`) is also accepted,
which sends the object as is, but it breaks if any value is not clean JSON.

Designed for the **Elasticsearch query** rule with a "top" _Group by_ on `client.ip`: that way `alert.id` is the
IP and `context.value` the number of documents for that IP. `context.hits` brings a sample of the documents (the
rule's size); it is advisable to limit it (e.g. 100) and select only the necessary fields.

| Module data            | Where it comes from                                                                                         |
| ---------------------- | ----------------------------------------------------------------------------------------------------------- |
| Alert ID               | `kibana:<rule.id>:<alert.uuid>` (or `alert.id`); a segment outside the pattern is replaced by its hash      |
| State                  | `state` field if present; otherwise `alert.actionGroup`: `recovered` = closed, any other = open             |
| Title                  | `context.title`, otherwise `rule.name`                                                                      |
| Condition / reference  | `rule.name` / `rule.id`                                                                                     |
| Priority               | Rule tag `critical`, `high`, `medium`, `low` (or `priority:<x>`, `severity:<x>`)                             |
| Link                   | `context.link`, otherwise `rule.url` (http/https only; `rule.url` requires `server.publicBaseUrl`)          |
| Open / close           | `date` (of the active action / of the recovery action)                                                      |
| IPs                    | `alert.id` if it is an IP, and the IPs in the documents                                                     |
| Requests per IP        | Documents for each IP; for the `alert.id` IP, `context.value`                                               |
| URLs per IP            | Documents grouped by IP, URL and HTTP status                                                                |
| Trigger                | `context.reason`, otherwise `context.message`                                                               |

Document fields (in `_source` or in `fields`, nested or dotted): IP `client.ip`, `source.ip`, `client_ip`,
`clientip`, `remote_addr`, `ip`; URL `url.original`, `url.path`, `request_uri`, `uri`, `url`, `path`; status
`http.response.status_code`, `status_code`, `status`, `response`; user agent `user_agent.original`, `user_agent`,
`http_user_agent`, `useragent`, `agent`; fingerprints `tls.client.ja3` / `ja3`, `tls.client.ja4` / `ja4`.

A **summary of alerts** action does not include `alert.uuid` and is rejected (the event is left as unprocessable).

## Examples

`Test/Fixture/grafana/` and `Test/Fixture/kibana/` contain sample notifications: open and resolution of the same
incident, groups with several alerts, truncated notifications, context as a string or an object, and invalid cases.

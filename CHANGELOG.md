<!--
Copyright (c) 2026-present Rubén García Rodela
Licensed under the Open Software License version 3.0
SPDX-License-Identifier: OSL-3.0
-->

# Changelog

All notable changes to this module are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the module follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1] - 2026-12-27

### Added

- **Block backends**: one-click and automatic blocking are no longer tied to Fastly. New extension point
  `Api\BlockBackendInterface` (pool `Model\Mitigation\Backend\BlockBackendPool` → `backends`) and the setting
  _Blocking (One Click) → Block Backend_, with three backends:
  - **Fastly** (Edge ACL and Edge Dictionary, as before; IPs and rules).
  - **nginx**: writes a `geo` blocklist file (default `var/aisentinel/nginx-blocklist.conf`) and confirms that
    nginx reloaded it (`.applied` marker, _Maximum Reload Delay_). IPs only.
  - **Cloudflare**: account IP list used by a WAF custom rule, through the API (asynchronous bulk operations).
    IPs only.
- **Native Grafana and Kibana sources** (`source/grafana`, `source/kibana`): Grafana Alerting webhooks with the
  default body and Kibana webhook connectors, without templates. IPs, user agent, JA3/JA4, requests per IP and
  URLs per IP are read from the rule labels / documents. Sample payloads in `Test/Fixture/grafana` and
  `Test/Fixture/kibana`.
- **Automatic block verifiers for Loki and Elasticsearch / OpenSearch** (`Model\Verifier\Loki`,
  `Model\Verifier\Elasticsearch`, base class `Model\Verifier\AbstractLogVerifier`): before blocking an IP they
  confirm in the logs that its traffic really exists, so alerts from Grafana, Kibana and the generic source can be
  blocked automatically.
- **`magelion:aisentinel:block:check [--backend=<code>]`**: read-only check that the block backend is ready (the
  Fastly-only `fastly:check` is kept).
- **`magelion:aisentinel:doctor [--format=json] [--offline]`**: read-only report of the environment (platform,
  page cache / CDN, client IP, sources, AI provider reachability, edge platform and block backend, automatic
  blocking and verifier coverage per source, cron, queue consumer, pending events, email). Statuses OK / INFO /
  WARN / FAIL / UNSUPPORTED; non-zero exit code when something fails. New extension point
  `Api\EnvironmentCheckInterface` (pool `Model\Doctor\CheckPool` → `checks`).
- `AutoBlockPolicy::getVerifiers()`.
- **Documentation**:
  - [Alert examples](docs/ALERT_EXAMPLES.md) / [Ejemplos de alertas](docs/es/EJEMPLOS_ALERTAS.md): generic
    alerts for New Relic, Grafana and Kibana (request floods, secret probing, other-platform scanning, exploit
    patterns, scanner user agents, 404 ratio, brute force, card testing, API scraping) and the business context
    needed to let volume-based alerts block.
  - [Grafana and Kibana sources](docs/GRAFANA_KIBANA_SOURCES.md) /
    [Fuentes Grafana y Kibana](docs/es/FUENTES_GRAFANA_KIBANA.md).
  - Installation and development guides: block backends, nginx and Cloudflare setup, Loki and Elasticsearch
    verification, "Adding a block backend", doctor checks; in English and Spanish.
- Spanish translations for all the new texts.

### Changed

- Texts, emails, admin pages, crons and the block grid speak of "the block backend" instead of Fastly; the
  grid's target filter lists the targets of every registered backend.
- `Exception\FastlyException` now extends the new `Exception\BlockBackendException` (which holds the HTTP status).
- _Automatic blocking → Mode_ "Live" label: "Live (block in the block backend)".
- `composer.json` description mentions the new sources and backends.
- `composer.json`: the Magento dependencies are bounded to the versions of Magento 2.4.4 and later (e.g.
  `magento/framework ^103.0`) instead of `*`, and the `version` field is removed (the version comes from the git
  tag).
- The nginx backend uses `Magento\Framework\Filesystem\Driver\File` instead of native file functions.
- Coding standard: clean under `phpcs --standard=Magento2` for PHP annotations and line length. Every method has a
  short description, long lines are wrapped, the misplaced `phpcs:ignore` of the pattern validator (the 2 errors of
  1.0.0) is fixed and the remaining intentional cases (static helpers of value objects, URL parsing, empty
  methods) are suppressed with a justification.

### Upgrade notes

- No database schema changes. The default block backend is `fastly`, so existing installations keep working
  as before without any configuration change.
- Run `bin/magento setup:upgrade` and, in production mode, `bin/magento setup:di:compile` (several constructors
  changed). Then `bin/magento magelion:aisentinel:doctor` to review the environment.

## [1.0.0] - 2026-12-24

### Added

- Initial release: inbound sources (New Relic and generic JSON), rule analysis, AI analysis (OpenAI-compatible
  and Anthropic), email notifications and digest, mitigation guides per edge platform, one-click and automatic
  blocking in Fastly with New Relic (NerdGraph) verification.

[1.0.1]: https://github.com/MageLionTech/ai-sentinel/compare/1.0.0...1.0.1
[1.0.0]: https://github.com/MageLionTech/ai-sentinel/releases/tag/1.0.0

<!--
Copyright (c) 2026-present Rubén García Rodela
Licensed under the Open Software License version 3.0
SPDX-License-Identifier: OSL-3.0
-->

# Changelog

All notable changes to this module are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the module follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2027-01-01

### Changed

- **Path rules: allowlist per rule**. Each rule now blocks either **everyone** or **everyone except the
  allowlist** (new column `allowlist_exempt`, default: except the allowlist), so the same set can block `/.env` for
  everyone and keep an endpoint only the ERP uses (e.g. `/rest/V1/erp-orders`) open just for allowlisted
  addresses. Admin form and grid (_Blocks_), CLI `path-rules add --everyone`, scope shown in `path-rules list` and
  `path-rules test`, and the panel counts both kinds.
  - Fastly writes up to two guarded blocks in the snippet (one without and one with the allowlist ACL); nginx
    writes `1`/`2` per rule (the `map` of the docs already handled both); Cloudflare combines
    `(everyone) or (not ip.src in $allowlist and (rest))` in the same custom rule.
  - `Api\PathRuleBackendInterface::publishPathRules()` keeps its signature: the rule rows carry `allowlist_exempt`
    and `$exemptAllowlist` is only the fallback for custom backends.

### Removed

- Setting _Path Rules → Allowlisted Addresses Skip Path Rules_ (`magelion_aisentinel/path_rules/exempt_allowlist`):
  the data patch `MigratePathRulesAllowlistSetting` moves it to the existing rules (if it was _No_, they apply to
  everyone) and deletes it. `Helper\Config::isPathRulesAllowlistExempt()` is gone.

## [1.1.0] - 2026-12-28

### Added

- **Allowlist** (_MageLion → AI Sentinel → Allowlist_, ACL `MageLion_AiSentinel::allowlist`): table of addresses
  and ranges (up to `/16` IPv4, `/32` IPv6) that are never blocked, with comment and optional expiry.
  - Published to the active backend through the new optional `Api\AllowlistBackendInterface`: Fastly allowlist
    ACL, nginx `geo` file (`var/aisentinel/nginx-allowlist.conf`, `$aisentinel_allowed`), Cloudflare IP list
    (`aisentinel_allowlist`). Entries carry the mark `aisentinel-allow:<id>`; others are never touched.
  - Adding an address removes its active blocks (and those inside the range) on every backend; blocking an
    allowlisted address (admin, CLI, automatic) is refused.
  - "Add to allowlist" from the alert page (block panel) and mass action _Unblock And Allowlist_ in _Edge blocks_.
  - Cron `magelion_aisentinel_sync_allowlist` (every 10 min) and _Check And Synchronize_: republish what is
    missing, remove leftovers, move entries when the backend changes, drop expired ones.
- **Path rules** (_MageLion → AI Sentinel → Path Rules_, ACL `MageLion_AiSentinel::path_rules`, setting _Path
  Rules → Enabled_): block requests by URL path in the backend, before Magento (`.env`, backups, WordPress
  probes...). Exact path, prefix or regular expression, optional exclusion pattern, case sensitivity.
  - Published as a whole with a fingerprint (`aisentinel-hash`) through the new optional
    `Api\PathRuleBackendInterface`: Fastly dynamic VCL snippet `magelion_path_rules`
    ([`docs/fastly/magelion_path_rules.vcl`](docs/fastly/magelion_path_rules.vcl)), nginx `map` file
    (`var/aisentinel/nginx-path-rules.conf`, `$aisentinel_path_blocked`), Cloudflare custom WAF rule (`ref`
    `aisentinel_path_rules`).
  - Safeguards: rules that would block vital store paths (home, checkout, customer, cart, REST/GraphQL, static,
    media, admin) and invalid or unsupported expressions are refused.
  - _Allowlisted Addresses Skip Path Rules_ (default Yes).
  - Cron `magelion_aisentinel_publish_path_rules` (every 10 min, only if the backend differs); rules are removed
    from the previous backend when it changes.
- CLI: `magelion:aisentinel:allowlist [list|add|remove|sync]` and
  `magelion:aisentinel:path-rules [list|add|delete|enable|disable|publish|test]`.
- Doctor section _Allowlist and path rules_ and readiness lines in `block:check`.
- Documentation: _Allowlist_ and _Path rules_ sections (EN/ES) with suggested starting rules.

### Changed

- The _Never block_ setting (`magelion_aisentinel/fastly_block/allowlist`) is replaced by the allowlist table; a
  data patch moves its values (normalized and within the allowlist limits) into the table and deletes the setting.
  Ranges wider than `/16` IPv4 or `/32` IPv6 stay in the old setting (honoured locally, not published, reported by
  the doctor) until split and added to the table.
- nginx: the recommended configuration combines blocklist, allowlist and path rules into `$aisentinel_deny`, and
  the reload helper watches every `var/aisentinel/nginx-*.conf` file.
- Cloudflare: path rules need the extra token permission **Zone WAF: Edit**; regex rules need a plan with the
  `matches` operator.

### Upgrade notes

- Run `bin/magento setup:upgrade` (two new tables and the data patch) and, in production mode,
  `bin/magento setup:di:compile`. Then `bin/magento magelion:aisentinel:allowlist sync`.
- If the old _Never block_ setting had ranges wider than `/16` IPv4 or `/32` IPv6, they are kept in that setting
  and honoured locally without being published; the doctor warns. Split them into narrower ranges and add them to
  _AI Sentinel → Allowlist_.
- nginx: update the server configuration (see _INSTALLATION → nginx_) to use the allowlist and path rules.
- Fastly: create the dynamic snippet `magelion_path_rules` once before enabling path rules.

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

[1.2.0]: https://github.com/MageLionTech/ai-sentinel/compare/1.1.0...1.2.0
[1.1.0]: https://github.com/MageLionTech/ai-sentinel/compare/1.0.1...1.1.0
[1.0.1]: https://github.com/MageLionTech/ai-sentinel/compare/1.0.0...1.0.1
[1.0.0]: https://github.com/MageLionTech/ai-sentinel/releases/tag/1.0.0

<!--
Copyright (c) 2026-present Rubén García Rodela
Licensed under the Open Software License version 3.0
SPDX-License-Identifier: OSL-3.0
-->

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/header-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/header-light.svg">
  <img src="docs/header-light.svg" alt="MageLion AiSentinel" width="415">
</picture>

**Languages:** English | [Español](docs/es/README.md)

Security module for Magento / Adobe Commerce that receives anomalous traffic alerts from a monitoring tool
(New Relic, Grafana, Kibana or any other one that sends a JSON webhook), stores them, analyzes them with rules
and, optionally, with AI, notifies by email and helps mitigate them: it explains how to do it on the project's
platform, allows blocking in one click (Fastly, Cloudflare or nginx) and can automatically block critical attacks.

It is a **generic, self-contained module**: it does not depend on any other functional module (it has its own AI
provider layer) and contains no project-specific logic. What is specific to each project (rules, sources,
verifiers, platforms...) is added from an extension module, without touching this one.

**Index:**
- [How it works](#how-it-works)
- [What each part does](#what-each-part-does)
- [Admin, CLI and crons](#admin-cli-and-crons)
- [Module structure](#module-structure)
- [Dependencies](#dependencies)
- [Installation and configuration](docs/INSTALLATION.md)
- [Development](docs/DEVELOPMENT.md)

## How it works

```text
Source (New Relic, Grafana, Kibana...) ───POST──▶ /aisentinel/webhook/receive/source/<code>
   ├─ module and source enabled? correct secret? sender IP allowed?            → if not, 403 (nothing is stored)
   ├─ size? JSON object? per-minute rate?                                     → 413 / 400 / 429
   └─ stores the raw body and responds 202 in milliseconds
                                   │
      immediate processing after responding (PHP-FPM) · message queue · rescue cron
                                   ▼
   EventProcessor: claims the event → the source normalizes it → AlertRecorder (one alert per source issue)
                                   ▼
   AlertFollowUp:  AlertAnalyzer  → severity level by rules (alert and each subject: IP, user agent, fingerprint)
                   AiAnalyzer     → LLM verdict per subject (optional)
                   AutoBlocker    → automatic blocking of critical attacks on the active backend (optional)
                   AlertNotifier  → email at the moment, daily digest or nothing, depending on the level
```

Principles followed throughout the module:
- **Stored first, processed later.** The webhook responds without calling anything external; analysis, AI and
  blocks come afterwards. If something fails, the original body is still stored and retried.
- **The payload is not to be trusted.** URLs, user agents and titles are chosen by whoever sends the traffic:
  they are validated, bounded, always displayed escaped and never inserted into configuration without checking
  their characters.
- **Idempotent.** An identical resend is not stored twice, each step claims its work atomically and the opening
  and closing of the same issue update the same alert.
- **Actions only with open alerts.** A closed alert, even if it arrives without an opening, is only notified.
- **The AI never decides the values on its own.** It cannot name IPs (it sees references `s1`, `s2`...), its
  response is validated in PHP and the values of any block (IP, CIDR, patterns) are computed by the code.
- **No certainty, no blocking.** Automatic blocking requires, in addition to the AI verdict, an independent
  verification of the webhook (whose evidence is written by whoever knows its secret) and only acts on what is
  unambiguous: a specific address, paths the rule recognizes, bot names. Everything else is notified and decided
  by a person.

## What each part does

| Part | What it does | By default |
|---|---|---|
| **Ingestion** | Webhook authenticated per source (secret in a header, optional sender IPs, maximum size and rate), raw storage, deduplication, queue and normalization. Included sources: New Relic, Grafana, Kibana and a generic JSON | Disabled |
| **Rules and levels** | Base level according to the source priority (or a per-condition adjustment) and deterministic rules that raise it: secret files, webshells, scanning of other platforms, library or empty user agents, excess 404s. Levels: info, low, medium, high, critical | Active with the module |
| **Notifications** | Email at the moment, daily digest or log only, configurable per level. An alert is notified once per level; it is notified again if it rises in level or new IPs appear | Disabled |
| **AI analysis** | An LLM (OpenAI-compatible or Anthropic) gives a verdict per subject with confidence, reasons, recommended action and mitigation type. Hourly budget, IP masking and model comparison | Disabled |
| **Mitigation guide** | Step-by-step instructions per platform (Fastly, Cloudflare, nginx, Apache, Varnish, AWS WAF or another) to block the IP, the user agent or the paths, or to rate limit, on the detail page and in the email | Active (Fastly) |
| **One-click blocking** | Blocks an IP or, on Fastly, a rule (bot name, user agent, TLS fingerprint or path), with duration, unblocking, expiry, reconciliation and safeguards. Backends: Fastly (Edge ACL and Dictionary), Cloudflare (IP list + WAF rule) and nginx (`geo` file); others, from an extension module | Disabled |
| **Automatic blocking** | Blocks on its own, within seconds, the critical IPs that the AI rates as malicious and an independent verification (New Relic, Loki or Elasticsearch) confirms, and, optionally, the paths they probed and the bot names the AI chooses. Dry-run, circuit breaker, duration by recurrence and mandatory email | Disabled (dry-run) |
| **Audit** | Insert-only log of everything the module does: alerts, level changes, emails, analyses, blocks | Always |

The details of each part and its configuration are in [docs/INSTALLATION.md](docs/INSTALLATION.md).

## Admin, CLI and crons

**Admin** (*MageLion → AI Sentinel*), with separate ACL permissions for each page and for blocking:
- **Alerts**: grid with level, AI verdict and status. The detail page shows the normalized data, the subjects with
  their level and the automatic decision, the rule findings, the AI analyses (model comparison), the mitigation
  guide with the block buttons, the context and each raw submission.
- **Received events**, **Edge blocks** (history, unblocking, unblock-and-allowlist and backend check) and **Audit**.
- **Allowlist** (addresses never blocked, published to the backend) and **Path Rules** (blocking by URL path in
  the backend: `.env`, backups, WordPress probes...). See [Allowlist](docs/INSTALLATION.md#allowlist) and
  [Path rules](docs/INSTALLATION.md#path-rules).
- **Configuration**: *Stores → Configuration → MAGELION EXTENSIONS → AI Sentinel* (global scope only).

![AI Sentinel alerts grid](docs/img/admin-alerts.png)

*Alerts grid (`MageLion → AI Sentinel → Alerts`), captured locally with documentation IPs.*

**CLI**:

| Command | Use |
|---|---|
| `magelion:aisentinel:replay [--source=newrelic] [--sync] <files...>` | Ingests stored payloads as if the source had sent them (tests) |
| `magelion:aisentinel:analyze [--all] [ids...]` | Recalculates the levels with the current rules (never sends emails) |
| `magelion:aisentinel:ai-analyze <ids...> [--model=...] [--ignore-budget] [--details] [--show-prompt]` | AI analysis now, model comparison or view the exact prompt |
| `magelion:aisentinel:doctor [--format=json] [--offline]` | Checks, read-only, the environment: platform, sources, AI, edge platform and block backend, automatic blocking, allowlist and path rules, cron and email (non-zero exit code if something fails) |
| `magelion:aisentinel:block:check [--backend=<code>]` | Checks, read-only, that the block backend is ready (`fastly:check`, Fastly only, is kept) |
| `magelion:aisentinel:block <ip> \| --rule=<type>:<value> \| --unblock=<id>` | Blocks or unblocks on the active backend with the same checks as the admin |
| `magelion:aisentinel:allowlist [list\|add\|remove\|sync] [<ip\|cidr\|id>] [--comment=...] [--days=N]` | Manages the allowlist and synchronizes it with the backend |
| `magelion:aisentinel:path-rules [list\|add\|delete\|enable\|disable\|publish\|test] [...]` | Manages, publishes and tests the path rules |

**Crons** (group `default`): `magelion_aisentinel_process_pending` (every 5 min, rescue of events and follow-ups),
`magelion_aisentinel_send_digest` (digest, according to configuration), `magelion_aisentinel_expire_blocks` (every
5 min), `magelion_aisentinel_reconcile_blocks` (hourly), `magelion_aisentinel_sync_allowlist` and
`magelion_aisentinel_publish_path_rules` (every 10 min, only if the backend differs) and `magelion_aisentinel_cleanup`
(daily, retention).

**Queue**: `magelion.aisentinel.event.process` (connection `db`). **Log**: `var/log/aisentinel.log`.

## Module structure

<pre>
MageLion_AiSentinel/
├── Api (extension points)
│   ├── Data
│   │   ├── NormalizedAlertInterface.php (Source-independent view of an alert)
│   │   └── SubjectInterface.php (IP, JA3/JA4 fingerprint or user agent of an alert)
│   ├── AutoBlockVerifierInterface.php (Extra check before an automatic block)
│   ├── BlockBackendInterface.php (Where blocks are executed: Fastly, nginx, Cloudflare...)
│   ├── EvidenceExtractorInterface.php (Source context → evidence for the rules)
│   ├── InboundSourceInterface.php (Adapter for a monitoring tool)
│   ├── LlmProviderInterface.php (AI provider with structured output)
│   ├── MitigationPlaybookInterface.php (Mitigation instructions for a platform)
│   └── RuleInterface.php (Deterministic analysis rule)
├── Block/Email/Notification.php (Body of the alert and digest emails)
├── Console/Command (replay, analyze, ai-analyze, doctor, block:check, fastly:check, block)
├── Controller
│   ├── Adminhtml (Alert, Event, Audit, Block: grids, detail page, block, unblock, check the backend)
│   └── Webhook/Receive.php (Endpoint for the sources)
├── Cron (ProcessPendingEvents, SendDigest, ExpireBlocks, ReconcileBlocks, Cleanup)
├── docs
│   ├── es (Spanish translation: README, INSTALACION, DESARROLLO, FUENTES_GRAFANA_KIBANA, EJEMPLOS_ALERTAS)
│   ├── fastly (VCL snippets for blocking by IP and by rules)
│   ├── img (screenshots)
│   ├── ALERT_EXAMPLES.md
│   ├── DEVELOPMENT.md
│   ├── GRAFANA_KIBANA_SOURCES.md
│   └── INSTALLATION.md
├── Helper/Config.php (All the configuration)
├── Model
│   ├── Ai (AiAnalyzer, PromptBuilder, VerdictValidator, IpMasker, AiResultPresenter)
│   ├── Analysis (AlertAnalyzer, BaseLevelResolver, Evidence, Finding, RulePool, Severity, Rule/*)
│   ├── Audit/AuditLogger.php
│   ├── AutoBlock (AutoBlocker, RuleAutoBlocker, AutoBlockPolicy, AutoBlockStatus)
│   ├── Doctor (CheckPool, CheckResult, Check/*: environment report of the doctor command)
│   ├── Cloudflare (CloudflareClient: IP lists, asynchronous operations and WAF rules)
│   ├── Fastly (FastlyClient: minimal ACL and dictionary API; Preflight: would it really block?)
│   ├── Ingestion/EventIngestor.php (Raw storage, deduplication, rate, queue)
│   ├── Llm (LlmRequest, LlmResponse, ProviderPool, Http/OpenAiCompatible, Http/Anthropic)
│   ├── Mitigation (BlockManager, BlockSafeguards, BlockRule, MitigationAdvisor, Playbook/*)
│   │   └── Backend (BlockBackendPool, FastlyBackend, NginxBackend, CloudflareBackend, CheckResult, CheckCache)
│   ├── Notification (AlertNotifier: decides; Mailer: sends; NotificationKind)
│   ├── Processing (EventProcessor, AlertRecorder, AlertFollowUp, ImmediateProcessor, Outcome)
│   ├── Source
│   │   ├── NewRelic (Source, EvidenceExtractor, NerdGraphVerifier)
│   │   ├── Grafana/Source.php, Kibana/Source.php (Native formats)
│   │   └── Pool.php (Registered sources; the generic one is a virtualType of the New Relic reader)
│   ├── Storage (EventStorage, AlertStorage, AiAnalysisStorage, MitigationStorage)
│   └── Verifier (AbstractLogVerifier, Loki\LokiVerifier, Elasticsearch\ElasticsearchVerifier)
├── Test/Fixture (newrelic, grafana, kibana: sample payloads with documentation IPs)
├── Ui/Component/Listing/Column (Grid options and actions)
├── ViewModel/AlertDetails.php (Alert detail page)
└── view/adminhtml (layouts, grids, detail page and email templates)
</pre>

Tables: `magelion_aisentinel_event` (raw submissions), `magelion_aisentinel_alert`,
`magelion_aisentinel_alert_subject`, `magelion_aisentinel_ai_analysis`, `magelion_aisentinel_mitigation` (blocks)
and `magelion_aisentinel_audit`.

## Dependencies

- **Magento**: `Magento_Backend`, `Magento_Config`, `Magento_Cron`, `Magento_Email`, `Magento_MessageQueue`,
  `Magento_Store` and `Magento_Ui`, plus `guzzlehttp/guzzle`.
- **Optional, with no code dependency**:
  - an **LLM provider** (OpenAI-compatible or Anthropic API) for the AI analysis;
  - a **block backend** for one-click and automatic blocking: **Fastly** (the credentials can be read from
    `Fastly_Cdn`, if installed, or configured separately), **Cloudflare** (API token) or **nginx** (`geo` file and
    a process that reloads it);
  - a **verifier** before an automatic block: **New Relic** (user key), **Loki** or
    **Elasticsearch / OpenSearch** (read-only credentials).

### Installation, configuration and development

- [Installation and configuration](docs/INSTALLATION.md): enable each part, configure the sources, the block backends
  and the AI, test locally and validate in a real environment.
- [Development](docs/DEVELOPMENT.md): architecture, data model and how to extend the module (sources, rules,
  AI providers, mitigation platforms, block backends, verifiers).
- [Alert examples](docs/ALERT_EXAMPLES.md): generic alerts for New Relic, Grafana and Kibana (request floods,
  `.env` probing, exploits, scanners, brute force, card testing...).
- [Changelog](CHANGELOG.md): changes in each version.

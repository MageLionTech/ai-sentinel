<!--
Copyright (c) 2026-present Rubén García Rodela
Licensed under the Open Software License version 3.0
SPDX-License-Identifier: OSL-3.0
-->

# Development

**Index:**

- [Architecture](#architecture)
- [Data model](#data-model)
- [How to extend the module](#how-to-extend-the-module)
- [Adding a source](#adding-a-source)
- [Adding a rule](#adding-a-rule)
- [Adding an AI provider](#adding-an-ai-provider)
- [Adding a mitigation platform](#adding-a-mitigation-platform)
- [Adding a block backend](#adding-a-block-backend)
- [Adding an automatic block verifier](#adding-an-automatic-block-verifier)
- [Changing the prompt](#changing-the-prompt)
- [Known limitations](#known-limitations)
- [Testing](#testing)
- [Principles that must not be broken](#principles-that-must-not-be-broken)

---

## Architecture

```
POST /aisentinel/webhook/receive/source/<code>
  Controller\Webhook\Receive
    Model\Webhook\ClientIpResolver       connection IP or trusted header IP (never X-Forwarded-For)
    Model\Webhook\RequestAuthenticator   source enabled, secret, sender IPs, size
    Model\Ingestion\EventIngestor        per-minute and per-source limit, stores the body as-is, deduplicates
    → 202 + magelion.aisentinel.event.process queue
    Model\Processing\ImmediateProcessor  (after fastcgi_finish_request) processes in the same request

Model\Processing\EventProcessor          claims the event (atomic), only once even with several paths
  Api\InboundSourceInterface::normalize() (via Model\Source\Pool)  → NormalizedAlertInterface
  Model\Processing\AlertRecorder         creates/updates the alert and subjects, decides the Outcome
  Model\Processing\AlertFollowUp         follow-up with claim and version (retryable)
    Model\Analysis\AlertAnalyzer         base level + EvidenceExtractorPool + RulePool
    Model\Ai\AiAnalyzer                  PromptBuilder → ProviderPool → VerdictValidator
    Model\AutoBlock\AutoBlocker          AutoBlockPolicy (+ verifiers) → BlockManager
      Model\AutoBlock\RuleAutoBlocker    paths and user agents → BlockManager
    Model\Notification\AlertNotifier     email at the moment or digest

Model\Mitigation\MitigationAdvisor       mitigation type per subject → PlaybookPool (detail page and email)
Model\Mitigation\BlockManager            block/unblock (BlockSafeguards) → Backend\BlockBackendPool → active backend
                                         (Fastly, nginx, Cloudflare or one from an extension module)
```

If something fails in the follow-up, it is retried with the rescue cron (`Cron\ProcessPendingEvents`). Both the
event and the follow-up have an atomic claim, so immediate processing, the queue consumer and the cron can coincide
without processing twice.

| Folder                               | Contents                                                                     |
| ------------------------------------ | ---------------------------------------------------------------------------- |
| `Api/`                               | Extension point interfaces and normalized DTOs                               |
| `Model/Source/`                      | Source pool and New Relic (also the generic one), Grafana and Kibana adapters |
| `Model/Analysis/`                    | Base level, evidence, rules and finding presentation                         |
| `Model/Ai/`, `Model/Llm/`            | Prompt, verdict validation, IP masking and HTTP providers                    |
| `Model/Mitigation/`                  | Per-platform guides, safeguards, blocks and backends (`Backend/`)            |
| `Model/Fastly/`, `Model/Cloudflare/` | API clients of the edge backends                                             |
| `Model/Verifier/`                    | Automatic blocking verifiers in Loki and Elasticsearch / OpenSearch          |
| `Model/AutoBlock/`                   | Automatic blocking policy and execution                                      |
| `Model/Storage/`                     | Table access (SQL with atomic conditions where there is concurrency)         |
| `Helper/Config.php`                  | All the configuration, with validation and safe default values               |

## Data model

| Table                               | Contents                                                                                                                      |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `magelion_aisentinel_event`         | Each received alert: untouched body, hash, sender IP, processing status and `outcome`                                         |
| `magelion_aisentinel_alert`         | One row per alert (`source_code` + external id): status, levels, findings, normalized context, follow-up and notification      |
| `magelion_aisentinel_alert_subject` | Subjects of each alert (IP, JA3, JA4, user agent) with their level, whether they were notified and the automatic blocking decision |
| `magelion_aisentinel_ai_analysis`   | Each AI analysis attempt: model, prompt, input hash, validated result, tokens and latency                                     |
| `magelion_aisentinel_mitigation`    | Edge blocks (real and simulated): value, type, expiry, origin and remote entry                                                |
| `magelion_aisentinel_audit`         | Admin, CLI and automatic actions                                                                                              |
| `magelion_aisentinel_allowlist`     | Allowlist: address or CIDR, comment, expiry, backend where it is published, remote entry and sync status                      |
| `magelion_aisentinel_path_rule`     | Path rules: name, match type, pattern, exception, case sensitivity, active flag and sort order                                |

The levels are integers (`Model\Analysis\Severity`): `0` info, `1` low, `2` medium, `3` high, `4` critical and `-1`
disabled.

## How to extend the module

All extension points are **pools configured in `di.xml`**: they are extended from another module without touching
this one. The recommended approach is a project-specific module, for example `Vendor_AiSentinelExtension`, which
declares the dependency in `etc/module.xml`:

```xml
<module name="Vendor_AiSentinelExtension">
    <sequence>
        <module name="MageLion_AiSentinel"/>
    </sequence>
</module>
```

and adds its elements in its **global** `etc/di.xml` (array-type arguments are merged across modules; in an area
`di.xml` they would replace the global ones):

| Extension point                    | Interface                                                    | Pool and argument                                     |
| ---------------------------------- | ------------------------------------------------------------ | ----------------------------------------------------- |
| Source                             | `Api\InboundSourceInterface`                                 | `Model\Source\Pool` → `sources`                       |
| Evidence extractor                 | `Api\EvidenceExtractorInterface`                             | `Model\Analysis\EvidenceExtractorPool` → `extractors` |
| Rule                               | `Api\RuleInterface`                                          | `Model\Analysis\RulePool` → `rules`                   |
| AI provider                        | `Api\LlmProviderInterface`                                   | `Model\Llm\ProviderPool` → `providers`                |
| Mitigation platform                | `Api\MitigationPlaybookInterface`                            | `Model\Mitigation\PlaybookPool` → `playbooks`         |
| Automatic block verifier           | `Api\AutoBlockVerifierInterface` (`supports()` + `verify()`) | `Model\AutoBlock\AutoBlockPolicy` → `verifiers`       |
| Block backend                      | `Api\BlockBackendInterface`                                  | `Model\Mitigation\Backend\BlockBackendPool` → `backends` |
| Doctor check                       | `Api\EnvironmentCheckInterface`                              | `Model\Doctor\CheckPool` → `checks`                     |

In all of them, **the `item` name is the code** of the element: it is the one stored in the database and used in
the configuration. After adding or changing elements: `bin/magento setup:upgrade` (if the module is new) and
`bin/magento cache:flush`. If the constructor of a module class changes, also delete its generated code
(`generated/code/MageLion/AiSentinel`).

## Adding a source

A source turns a webhook body into a normalized alert. If the tool allows customizing the body, no code is needed:
the generic source is enough (see [INSTALLATION.md](INSTALLATION.md#generic-source-grafana-elastic-datadog)).
A new source is needed when the format is fixed (e.g. a tool's native webhook).

1. **Class** implementing `Api\InboundSourceInterface`:
    ```php
    class ExampleSource implements InboundSourceInterface
    {
        public function getCode(): string { return 'example'; }
        public function getLabel(): string { return 'Example Monitoring'; }

        public function normalize(array $payload): NormalizedAlertInterface
        {
            // The payload is untrusted: validate every value and keep only well-formed ones.
            $issueId = (string)($payload['alert']['id'] ?? '');
            if (!preg_match('/^[A-Za-z0-9._:-]{1,128}$/', $issueId)) {
                throw new InvalidPayloadException(__('The payload has no valid alert id.'));
            }
            // ...state (mandatory: never guess open/closed), priority, subjects, dates, context
            return new NormalizedAlert('example', $issueId, $state, $title, $condition, ...);
        }
    }
    ```
    - Throw `Exception\InvalidPayloadException` if it cannot be normalized: the event is left as `rejected`.
    - **An unknown state is rejected**, not interpreted: treating a closure as an opening would trigger actions.
    - The subjects are `Model\Data\Subject` with the types of `Api\Data\SubjectInterface`, with the canonical value
      (IP validated with `filter_var`, lowercase fingerprints, trimmed user agent).
    - `getContext()` holds what the evidence extractor will later read (and the AI will see): only useful data and
      already bounded in size.
    - If the format is that of the documented schema with other field names, `Model\Source\NewRelic\Source` can be
      reused as a `virtualType` with other `code` and `label`, as the generic source does.
2. **Registration** in `di.xml`:
    ```xml
    <type name="MageLion\AiSentinel\Model\Source\Pool">
        <arguments>
            <argument name="sources" xsi:type="array">
                <item name="example" xsi:type="object">Vendor\AiSentinelExtension\Model\Source\ExampleSource</item>
            </argument>
        </arguments>
    </type>
    ```
3. **Configuration**: a `source_<code>` group in the `magelion_aisentinel` section of the extension module's
   `system.xml`, with the same fields as `source_generic` (`enabled`, `auth_header`, `auth_secret` with
   `Magento\Config\Model\Config\Backend\Encrypted`, `allowed_ips` with `MageLion\AiSentinel\Model\Config\Backend\CidrList`,
   `max_payload_kb`) and its default values in `config.xml`. `Helper\Config` reads any source through that path, and
   the webhook becomes available at `/aisentinel/webhook/receive/source/<code>`.
4. **Evidence** (optional but recommended): without an extractor, the alert has a base level but no rule finds
   anything. Implement `Api\EvidenceExtractorInterface`, which turns the stored context into `Model\Analysis\Evidence`:
    - `requests`: rows `{ip|null, url, status|null, count}`;
    - `profiles`: rows `{ip, requests, pct_404, pct_origin, user_agent}`, with `null` when the value is unknown.

    `ip = null` indicates evidence not attributed to an IP, which therefore has a level ceiling. Register it in
    `EvidenceExtractorPool` → `extractors` with the source code. It must tolerate any shape of data: the context
    comes from an untrusted payload.

5. **Fixtures and testing**: leave anonymized examples (documentation IPs) and replay them with
   `magelion:aisentinel:replay --sync --source=example <file>`.

## Adding a rule

A rule reads the `Evidence` and returns `Model\Analysis\Finding`. It only raises levels: it never blocks on its own.

**URL pattern rule** (the most common): it needs no class, a `virtualType` of
`Model\Analysis\Rule\UrlPatternRule` is enough:

```xml
<virtualType name="Vendor\AiSentinelExtension\Model\Rule\AdminProbeRule"
             type="MageLion\AiSentinel\Model\Analysis\Rule\UrlPatternRule">
    <arguments>
        <argument name="code" xsi:type="string">admin_probe</argument>
        <argument name="label" xsi:type="string">Probing for admin panels</argument>
    </arguments>
</virtualType>
<type name="MageLion\AiSentinel\Model\Analysis\RulePool">
    <arguments>
        <argument name="rules" xsi:type="array">
            <item name="admin_probe" xsi:type="object">Vendor\AiSentinelExtension\Model\Rule\AdminProbeRule</item>
        </argument>
    </arguments>
</type>
```

with its fields in the `analysis` group of `system.xml`, following the pattern of the existing ones:

- `rule_<code>_level`, with source model `MageLion\AiSentinel\Model\Config\Source\RuleLevel` (`-1` disables it);
- `rule_<code>_patterns`, with backend model `MageLion\AiSentinel\Model\Config\Backend\PatternList`, which validates
  the expressions on save.

Put the default values in `config.xml` (`magelion_aisentinel/analysis/rule_<code>_level` and `_patterns`).

**Rule with its own logic**: implement `Api\RuleInterface`, read the level with `Helper\Config::getRuleLevel()`
(return `[]` if it is `Severity::DISABLED`) and create one `Finding` per IP (or `ip = null` if the evidence does not
belong to any). The examples (`examples`) are received, untrusted values: bound the number and length, as
`UrlPatternRule` does. See `ErrorRatioRule` and `UserAgentRule`.

If the rule is **hard evidence** and its paths must be able to be blocked automatically, add its code to the
`PATH_RULES` constant of `Model\AutoBlock\RuleAutoBlocker` and of `Model\Mitigation\MitigationAdvisor` (which
decides to propose a block without AI).

After changing rules, recalculate what is stored with `bin/magento magelion:aisentinel:analyze --all`.

## Adding an AI provider

The module does not depend on any other AI module: each provider is its own HTTP class. Registered providers appear
on their own in the configuration's _Provider_ selector.

If the API is OpenAI-compatible (Chat Completions), no code is needed: just configure its base URL with the
_OpenAI-compatible_ provider. If it is not, extend `Model\Llm\Http\AbstractHttpProvider`, which already handles the
call with Guzzle, the maximum time, the absence of redirects, errors and logging:

```php
class ExampleProvider extends AbstractHttpProvider
{
    public function getCode(): string { return 'example'; }

    protected function resolveBaseUrl(?string $configured): string
    {
        return rtrim($configured ?: 'https://api.example.com/', '/') . '/';
    }

    protected function getEndpointPath(): string { return 'v1/generate'; }

    protected function buildHeaders(LlmRequest $request): array
    {
        return ['Authorization' => 'Bearer ' . $request->getApiKey(), 'Content-Type' => 'application/json'];
    }

    protected function buildPayload(LlmRequest $request): array
    {
        // System prompt, untrusted user content and the JSON schema ($request->getSchema()),
        // using the vendor's structured output feature when it has one.
    }

    protected function parseResponse(array $body): LlmResponse
    {
        // Decoded JSON object + raw text + token usage; throw LlmException when there is no content.
    }
}
```

and register it:

```xml
<type name="MageLion\AiSentinel\Model\Llm\ProviderPool">
    <arguments>
        <argument name="providers" xsi:type="array">
            <item name="example" xsi:type="object">Vendor\AiSentinelExtension\Model\Llm\ExampleProvider</item>
        </argument>
    </arguments>
</type>
```

Even if the provider guarantees structured output, **the response always goes through `Model\Ai\VerdictValidator`**:
the provider only transports. To show a readable name in the selector, add it to
`Model\Config\Source\LlmProvider` (otherwise the code is shown).

## Adding a mitigation platform

A guide explains how to apply each type of mitigation on a platform; it does not execute anything. Extend
`Model\Mitigation\Playbook\AbstractPlaybook` and implement `blockIp()`, `blockUserAgent()`, `blockPath()` and
`rateLimit()`. Each method returns `prerequisites`, `steps` (`{title, text, code|null}`), `undo` and `notes`. If the
platform has no reasonable way to apply that type, `steps` is empty and `notes` explains what to do.

- The values come from `Model\Mitigation\Target` (validated IP or CIDR, user agent or path pattern). **Text from the
  AI or from the payload is never inserted without validation**: if `getUserAgentPattern()` or `getPathPattern()`
  return `null`, use `UA_PLACEHOLDER` / `PATH_PLACEHOLDER`, and the common note explains why.
- Configurable resource names (ACL, file, IP set...) go in fields of the `mitigation` group.

Register it in `Model\Mitigation\PlaybookPool` → `playbooks`: it appears on its own in _Edge platform_.

## Adding a block backend

A backend executes the blocks (one-click, CLI and automatic) where the project applies them: an edge (Fastly,
Cloudflare, Akamai, AWS WAF...) or a web server (nginx, Apache...). **It only reads and writes its list**: the
safeguards, the module's allowlist, recent orders, duration, recording in `magelion_aisentinel_mitigation`, audit,
expiry and reconciliation are handled by `BlockManager`, the same for all of them. Implement
`Api\BlockBackendInterface`:

| Method                                          | What it does                                                                                                     |
| ----------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `getCode()` / `getLabel()`                      | Code (the `item` one, the one stored in the configuration) and readable name for messages                        |
| `isConfigured()`                                | Whether it has credentials / settings, without remote calls                                                      |
| `getIpTarget()` / `getRuleTarget()`             | `target` value stored in each block (e.g. `akamai_netlist`); `getRuleTarget()` `null` if there are no rules      |
| `check(bool $useCache)` / `getCachedCheck()`    | Checks, read-only, that a block written now would really block (credentials, list, **that something reads it**). See `CheckResult` and `CheckCache` |
| `assertAddressAllowed()`                        | The backend's own protection (e.g. its allowlist); throws `LocalizedException` to reject                         |
| `getContainer($scope, $check)`                  | Name and id of the list where the IPs or the rules go                                                            |
| `addAddress()` / `addRule()`                    | Adds the entry **with the mark** it receives (`aisentinel:<id> ...`) and returns its id                          |
| `remove($target, $containerId, $entryId)`       | Removes an entry; `false` if it was no longer there                                                              |
| `listEntries()`                                 | All the entries of its lists (`{id, mark}`), for reconciliation                                                  |

Register it from the project module:

```xml
<type name="MageLion\AiSentinel\Model\Mitigation\Backend\BlockBackendPool">
    <arguments>
        <argument name="backends" xsi:type="array">
            <item name="akamai" xsi:type="object">Vendor\AiSentinelExtension\Model\AkamaiBackend</item>
        </argument>
    </arguments>
</type>
```

It appears on its own in _Blocking (One Click) → Block Backend_ and in `block:check --backend=akamai`. Rules to
follow:

- **It only touches its own entries**: modify or delete only entries with the `aisentinel:` mark.
- **Errors** as `Exception\BlockBackendException` (the message is shown to the user: no secrets).
- **`check()` must fail if nothing applies the list** (like the VCL on Fastly, the WAF rule on Cloudflare or the
  `.applied` file on nginx): a block that does not block is worse than none, because it gives a false sense of
  security.
- One `target` per list type and **different from that of other backends**: `BlockManager` uses it to remove each
  block from the backend where it was applied even if the backend is changed later.
- Encrypted credentials (`Magento\Config\Model\Config\Backend\Encrypted`) and a configurable API URL (test
  doubles).

`Model\Mitigation\Backend\NginxBackend` (local file), `CloudflareBackend` (API with asynchronous operations) and
`FastlyBackend` (IPs and rules) are the examples.

`magelion:aisentinel:doctor` reports the new backend with no extra code (it reuses `check()`). For anything
else the environment needs (a CDN header, a sidecar, an external service), a module can add its own section to
the report: a class implementing `Api\EnvironmentCheckInterface` (`run(bool $network)` returns
`Model\Doctor\CheckResult` lines with status `ok`, `info`, `warn`, `fail` or `unsupported`; read-only, and no
network calls when `$network` is false) registered in the `checks` argument of `Model\Doctor\CheckPool`.

### Optional: allowlist and path rules

A backend can also implement two optional interfaces; without them the module still honors its own allowlist and
the admin says the backend does not support path rules:

- **`Api\AllowlistBackendInterface`**: `checkAllowlist()` (list ready and its id), `addAllowlistEntry($containerId, $cidr,
  $mark)`, `removeAllowlistEntry($containerId, $entryId)` and `listAllowlistEntries($containerId)`. The mark is
  `aisentinel-allow:<id> ...`; `Model\Allowlist\AllowlistManager` (and its cron) only touch entries with that
  mark, so entries added by hand are kept.
- **`Api\PathRuleBackendInterface`**: `checkPathRules()` (ready, plus the `published_hash` read back from the
  backend, `null` if nothing is published), `validatePathRule()` (reject what the backend cannot express, e.g.
  lookarounds on Cloudflare) and `publishPathRules(array $rules, bool $exemptAllowlist, string $hash)` (replaces
  the **whole** set, idempotent; an empty set clears it, which is what happens when the backend changes). Since
  1.2.0 each rule row carries `allowlist_exempt` (1: allowlisted addresses skip it, 0: everyone), so a set can mix
  both: read `$rule['allowlist_exempt'] ?? $exemptAllowlist` (the argument is only the fallback, the publisher
  passes `true`).
  `Model\PathRule\PathRuleValidator` already rejects invalid regular expressions and rules that would block vital
  store paths before the backend sees them.

The three built-in backends are the examples (ACL + dynamic VCL snippet; `geo` + `map` files; IP list + custom WAF
rule).

## Adding an automatic block verifier

A verifier confirms, through a channel independent of the webhook, that an IP's traffic really exists before
blocking it automatically (e.g. by asking the monitoring tool). **Without a verifier that supports the alert there
is no automatic blocking**: all the webhook evidence is written by whoever knows its secret. That is why a new
source is not blocked automatically until it has its verifier. Implement `Api\AutoBlockVerifierInterface`:

```php
public function supports(array $alert): bool
{
    // Only its own source's alerts, and only when it is configured.
    return $alert['source_code'] === 'example' && $this->config->isExampleVerificationEnabled();
}

public function verify(array $alert, array $subject): ?string
{
    try {
        $requests = $this->client->countRequestsFrom($subject['value']); // Re-validate the IP first.
    } catch (Throwable $exception) {
        return (string)__('Could not verify the traffic: %1', $exception->getMessage()); // Fail closed.
    }
    return $requests >= $this->config->getExampleMinRequests()
        ? null
        : (string)__('The monitoring tool only confirms %1 request(s): the alert may be forged.', $requests);
}
```

and register it in `Model\AutoBlock\AutoBlockPolicy` → `verifiers`. `verify()` returns `null` to allow or the reason
for rejection, and **it must fail closed**: if it cannot answer, it rejects, and the block is left to a person. Never
put the subject value into the query without validating it again (canonical IP in quotes).
`Model\Source\NewRelic\NerdGraphVerifier` is the example.

For a log backend, extend `Model\Verifier\AbstractLogVerifier`: it already handles `supports()` (enabled and
source selected), IP validation, the minimum number of requests, the messages, failure logging and the HTTP client
(timeouts, no redirects, errors → exception). You only need to implement `getBackendName()`,
`getConfigurationError()` and `countRequests(string $ip)`, with a configuration class that extends
`Model\Verifier\AbstractVerifierConfig` (its own group, `sources`, `url`, `auth_type`, `min_requests`...).
`Model\Verifier\Loki\LokiVerifier` and `Model\Verifier\Elasticsearch\ElasticsearchVerifier` are the examples.

## Changing the prompt

The prompt is in `Model\Ai\PromptBuilder` and the verdict schema is in the same place and in `VerdictValidator`.

- **Bump `PromptBuilder::PROMPT_VERSION`** with any change: it is part of the input hash, so already analyzed data
  is analyzed again and each analysis stores which version it was done with.
- Instructions and data are always kept separate, and the data is marked as untrusted. Subjects appear as references
  (`s1`, `s2`...): the AI neither sees nor can write IPs, and the code translates the references.
- If a field is added to the verdict, validate it in `VerdictValidator` with a safe default value.
- Before touching the prompt, it is worth testing whether the configuration's _business context_ is enough.
- To see the exact prompt without calling the provider: `bin/magento magelion:aisentinel:ai-analyze <id> --show-prompt`.

## Known limitations

- **One-click and automatic blocking exist for Fastly, nginx and Cloudflare**; the other platforms have a
  mitigation guide and can add their backend from an extension module. Only Fastly blocks rules (user agent, bot,
  fingerprint, path); nginx and Cloudflare, only IPs.
- **nginx does not block what a cache in front of it serves** (Varnish, CDN): those responses never reach nginx.
- The configuration is global only.
- The rules are deterministic and only raise levels. The AI only decides the mitigation type and the automatic
  blocking, never the level or the emails.

## Testing

**Replaying alerts** (without HTTP or queue; also works with the module disabled):

```bash
bin/magento magelion:aisentinel:replay --sync Test/Fixture/newrelic/*.json
bin/magento magelion:aisentinel:analyze <id>
bin/magento magelion:aisentinel:ai-analyze <id> --show-prompt
```

**Test doubles**: all external services have a configurable URL, so they can be replaced by a local server that
imitates their response (e.g. a PHP script with `php -S` inside the container):

| Service         | Where the URL is changed                             |
| --------------- | ---------------------------------------------------- |
| Fastly          | _Fastly blocking → API URL_                          |
| Cloudflare      | _Blocking In Cloudflare → Cloudflare API URL_        |
| Loki            | _Automatic Blocking: Verification In Loki → Loki URL_ |
| Elasticsearch   | _Automatic Blocking: Verification In Elasticsearch / OpenSearch → Cluster URL_ |
| NerdGraph       | _New Relic verification → NerdGraph URL Override_    |
| AI provider     | _AI analysis → Base URL_                             |

The local mock used for this module answers Fastly (ACL, dictionary, dynamic snippet) and Cloudflare (IP lists,
bulk operations, rulesets) calls; its failure switches (e.g. `fastly_snippet`, `cf_allow_list`, `cf_waf_allow`)
simulate a missing snippet, list or permission.

This is how the preflight check, blocking and unblocking, expiry, reconciliation, the verifier's fail-closed
behavior and invalid or truncated AI responses are tested without touching real services. For emails, use a local
SMTP catcher (e.g. MailHog).

![MailHog inbox](img/mailhog-inbox.png)

*Alert email captured by MailHog during local testing.*

**Quality**: run PHPCS with the chosen standard and PHPStan at level 5. From Magento's root, use the module's real
path in `MODULE_DIR` and the installed standard in `PHPCS_STANDARD`:

```bash
vendor/bin/phpcs --standard="$PHPCS_STANDARD" "$MODULE_DIR"
vendor/bin/phpstan analyse -l 5 "$MODULE_DIR"
```

## Principles that must not be broken

- **Store first**: the body is stored as-is before interpreting it; everything else can be reprocessed.
- **Nothing in the payload is trusted**: it is validated field by field, and whatever does not validate is discarded
  and counted.
- **The AI does not name targets**: it sees references, and the values that end up in an action or in a snippet are
  set by the code from normalized data.
- **Fail closed**: without a valid AI response, without an independent verifier confirming the traffic, or with a
  failed preflight check, there is no automatic blocking. Without certainty, a person is notified and decides.
- **Automatic only for the unambiguous**: a single address (never a range), paths that the rule recognizes in the
  path itself, bot names that are not browsers, search engines or HTTP libraries. Everything else is a suggestion.
- **Only its own**: the module only modifies or deletes remote entries with its `aisentinel:<id>` tag.
- **Actions only on open alerts**; a closure never blocks.
- **Language**: code, comments and UI texts in English, with translations in `i18n/`; the documentation, by default in English with a Spanish translation in `docs/es/`.

**Other documents:**

- [Home](../README.md)
- [Installation and configuration](INSTALLATION.md)

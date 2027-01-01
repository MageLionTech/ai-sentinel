<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation\Backend;

use MageLion\AiSentinel\Api\AllowlistBackendInterface;
use MageLion\AiSentinel\Api\BlockBackendInterface;
use MageLion\AiSentinel\Api\PathRuleBackendInterface;
use MageLion\AiSentinel\Exception\BlockBackendException;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Cloudflare\CloudflareClient;
use MageLion\AiSentinel\Model\Storage\PathRuleStorage;
use Magento\Framework\Exception\LocalizedException;

/**
 * Cloudflare blocking: IPs go to an account IP list (target "cloudflare_list"), with the module's
 * mark as the item comment, and a custom WAF rule of the zone blocks the list
 * ("ip.src in $<list name>", action block or challenge). Changes are live in seconds. The check
 * fails when no enabled WAF rule of the zone uses the list: items in it would block nothing.
 * Rule blocks (user agent, path...) are not supported: only addresses.
 *
 * Allowlist: a second account IP list; the blocking WAF rule must exclude it ("and not ip.src in $<list>").
 * Path rules: one custom WAF rule of the zone, owned by the module (ref "aisentinel_path_rules"), rewritten
 * as a whole on every change.
 */
class CloudflareBackend implements BlockBackendInterface, AllowlistBackendInterface, PathRuleBackendInterface
{
    public const CODE = 'cloudflare';
    public const TARGET = 'cloudflare_list';
    public const PATH_RULES_REF = 'aisentinel_path_rules';

    private const MAX_EXPRESSION_LENGTH = 4096;
    private const PATH = 'http.request.uri.path';

    private const BLOCKING_ACTIONS = ['block', 'challenge', 'managed_challenge', 'js_challenge'];

    /**
     * @param Config $config
     * @param CloudflareClient $client
     * @param CheckCache $checkCache
     */
    public function __construct(
        private readonly Config $config,
        private readonly CloudflareClient $client,
        private readonly CheckCache $checkCache
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return self::CODE;
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return 'Cloudflare';
    }

    /**
     * @inheritDoc
     */
    public function isConfigured(): bool
    {
        return $this->client->isConfigured();
    }

    /**
     * @inheritDoc
     */
    public function getIpTarget(): string
    {
        return self::TARGET;
    }

    /**
     * @inheritDoc
     */
    public function getRuleTarget(): ?string
    {
        return null;
    }

    /**
     * @inheritDoc
     */
    public function check(bool $useCache = true): array
    {
        if ($useCache && ($cached = $this->getCachedCheck()) !== null) {
            return $cached;
        }
        $result = CheckResult::finish($this->run(), false);
        $this->checkCache->save(self::CODE, $this->settings(), $result);
        return $result;
    }

    /**
     * @inheritDoc
     */
    public function getCachedCheck(): ?array
    {
        return $this->checkCache->load(self::CODE, $this->settings());
    }

    // phpcs:disable Magento2.CodeAnalysis.EmptyBlock -- intentionally empty: nothing to check on this backend
    /**
     * @inheritDoc
     */
    public function assertAddressAllowed(array $target, array $check): void
    {
        // Cloudflare's own allow rules are not read: the module's allowlist and safeguards apply.
    }
    // phpcs:enable Magento2.CodeAnalysis.EmptyBlock

    /**
     * @inheritDoc
     */
    public function getContainer(string $scope, ?array $check): array
    {
        return ['name' => $this->config->getCloudflareListName(), 'id' => $check['list_id'] ?? null];
    }

    /**
     * @inheritDoc
     */
    public function addAddress(string $containerId, array $target, string $mark): string
    {
        // A single address goes without prefix; an IPv6 /64 as a range.
        return $this->client->addItem(
            $containerId,
            $target['subnet'] === null ? (string)$target['ip'] : (string)$target['cidr'],
            $mark
        );
    }

    /**
     * @inheritDoc
     */
    public function addRule(string $containerId, string $key, string $mark): string
    {
        throw new BlockBackendException(__('Cloudflare blocking only supports IP addresses.'));
    }

    /**
     * @inheritDoc
     */
    public function remove(string $target, string $containerId, string $entryId): bool
    {
        return $this->client->deleteItem($containerId, $entryId);
    }

    /**
     * @inheritDoc
     */
    public function listEntries(): array
    {
        if (!$this->client->isConfigured()) {
            return [];
        }
        $list = $this->client->findList($this->config->getCloudflareListName());
        if ($list === null) {
            return [];
        }
        return [[
            'target' => self::TARGET,
            'container_id' => (string)$list['id'],
            'entries' => array_map(
                static fn(array $item): array => [
                    'id' => (string)($item['id'] ?? ''),
                    'mark' => (string)($item['comment'] ?? ''),
                ],
                $this->client->listItems((string)$list['id'])
            ),
        ]];
    }

    /**
     * @inheritDoc
     */
    public function checkAllowlist(): array
    {
        $name = $this->config->getCloudflareAllowlistName();
        if (!$this->client->isConfigured()) {
            return ['ok' => false, 'name' => $name, 'id' => null, 'detail' => (string)__(
                'No Cloudflare account id or API token is configured.'
            )];
        }
        $list = $this->client->findList($name);
        if ($list === null || ($list['kind'] ?? '') !== 'ip') {
            return ['ok' => false, 'name' => $name, 'id' => null, 'detail' => (string)__(
                'The account has no IP list named "%1": create it (Manage Account > Configurations > Lists).',
                $name
            )];
        }
        return ['ok' => true, 'name' => $name, 'id' => (string)$list['id'], 'detail' => (string)__(
            'The IP list "%1" exists (%2 item(s)).',
            $name,
            (int)($list['num_items'] ?? 0)
        )];
    }

    /**
     * @inheritDoc
     */
    public function addAllowlistEntry(string $containerId, string $cidr, string $mark): string
    {
        [$ip, $prefix] = explode('/', $cidr) + [1 => null];
        $single = $prefix === null || (int)$prefix === (str_contains($ip, ':') ? 128 : 32);
        // A single address goes without prefix; ranges as CIDR.
        return $this->client->addItem($containerId, $single ? $ip : $cidr, $mark);
    }

    /**
     * @inheritDoc
     */
    public function removeAllowlistEntry(string $containerId, string $entryId): bool
    {
        return $this->client->deleteItem($containerId, $entryId);
    }

    /**
     * @inheritDoc
     */
    public function listAllowlistEntries(string $containerId): array
    {
        return array_map(
            static fn(array $item): array => [
                'id' => (string)($item['id'] ?? ''),
                'cidr' => (string)($item['ip'] ?? ''),
                'mark' => (string)($item['comment'] ?? ''),
            ],
            $this->client->listItems($containerId)
        );
    }

    /**
     * @inheritDoc
     */
    public function checkPathRules(): array
    {
        $zoneId = $this->config->getCloudflareZoneId();
        if (!$this->client->isConfigured() || $zoneId === '') {
            return ['ok' => false, 'published_hash' => null, 'detail' => (string)__(
                'The Cloudflare API token, account id and zone id are needed to publish path rules.'
            )];
        }
        try {
            $rule = $this->findPathRule($this->client->getCustomRuleset($zoneId));
        } catch (LocalizedException $exception) {
            return ['ok' => false, 'published_hash' => null, 'detail' => $exception->getMessage()];
        }
        $hash = $rule !== null && preg_match('/\[aisentinel-hash:(\w+)\]/', (string)($rule['description'] ?? ''), $m)
            ? $m[1]
            : null;
        return ['ok' => true, 'published_hash' => $hash, 'detail' => $rule !== null
            ? (string)__('The custom WAF rule "%1" is managed by the module.', (string)($rule['description'] ?? ''))
            : (string)__('The module creates its own custom WAF rule in the zone when rules are published.')];
    }

    /**
     * @inheritDoc
     */
    public function validatePathRule(array $rule): void
    {
        $regexes = [];
        if ((string)$rule['match_type'] === PathRuleStorage::MATCH_REGEX) {
            $regexes[] = (string)$rule['pattern'];
        }
        if (trim((string)($rule['exclude_pattern'] ?? '')) !== '') {
            $regexes[] = (string)$rule['exclude_pattern'];
        }
        foreach ($regexes as $regex) {
            // Cloudflare evaluates regular expressions with the Rust regex engine: no lookaround or backreferences.
            if (preg_match('/\(\?<?[=!]|\(\?>|\\\\[1-9]|\\\\[kKQEGgZ]|[*+?}]\+/', $regex)) {
                throw new LocalizedException(__(
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    'Cloudflare does not support lookarounds, atomic groups, backreferences or possessive quantifiers in regular expressions: "%1".',
                    $regex
                ));
            }
        }
        if (preg_match('/[\x00-\x1f\x7f]/', (string)$rule['pattern'] . (string)($rule['exclude_pattern'] ?? ''))) {
            throw new LocalizedException(__('Path rules cannot contain control characters.'));
        }
    }

    /**
     * @inheritDoc
     */
    public function publishPathRules(array $rules, bool $exemptAllowlist, string $hash): void
    {
        $zoneId = $this->config->getCloudflareZoneId();
        if (!$this->client->isConfigured() || $zoneId === '') {
            throw new BlockBackendException(__(
                'The Cloudflare API token, account id and zone id are needed to publish path rules.'
            ));
        }
        $ruleset = $this->client->getCustomRuleset($zoneId);
        $existing = $this->findPathRule($ruleset);
        if ($rules === []) {
            if ($existing !== null) {
                $this->client->deleteRulesetRule($zoneId, (string)$ruleset['id'], (string)$existing['id']);
            }
            return;
        }
        $everyone = [];
        $exempted = [];
        foreach ($rules as $rule) {
            $this->validatePathRule($rule);
            if ((bool)($rule['allowlist_exempt'] ?? $exemptAllowlist)) {
                $exempted[] = $this->buildCondition($rule);
            } else {
                $everyone[] = $this->buildCondition($rule);
            }
        }
        $parts = $everyone;
        if ($exempted !== []) {
            $group = '(' . implode(' or ', $exempted) . ')';
            $allowlist = $this->config->getCloudflareAllowlistName();
            if ($this->client->findList($allowlist) !== null) {
                $group = sprintf('(not ip.src in $%s and %s)', $allowlist, $group);
            }
            $parts[] = $group;
        }
        $expression = '(' . implode(' or ', $parts) . ')';
        if (strlen($expression) > self::MAX_EXPRESSION_LENGTH) {
            throw new BlockBackendException(__(
                // phpcs:ignore Generic.Files.LineLength.TooLong
                'The path rules make a Cloudflare expression of %1 characters (the limit is %2): merge or remove rules.',
                strlen($expression),
                self::MAX_EXPRESSION_LENGTH
            ));
        }
        $definition = [
            'ref' => self::PATH_RULES_REF,
            'description' => sprintf('MageLion AI Sentinel path rules [aisentinel-hash:%s]', $hash),
            'expression' => $expression,
            'action' => 'block',
            'enabled' => true,
        ];
        if ($ruleset === null) {
            $this->client->createCustomRuleset($zoneId, $definition);
        } elseif ($existing === null) {
            $this->client->addRulesetRule($zoneId, (string)$ruleset['id'], $definition);
        } else {
            $this->client->updateRulesetRule($zoneId, (string)$ruleset['id'], (string)$existing['id'], $definition);
        }
    }

    /**
     * Finds the rule of the module in the zone custom ruleset.
     *
     * @param array|null $ruleset
     * @return array|null
     */
    private function findPathRule(?array $ruleset): ?array
    {
        foreach ((array)($ruleset['rules'] ?? []) as $rule) {
            if (is_array($rule) && ($rule['ref'] ?? '') === self::PATH_RULES_REF) {
                return $rule;
            }
        }
        return null;
    }

    /**
     * Builds the Cloudflare expression of a path rule.
     *
     * @param array $rule
     * @return string
     */
    private function buildCondition(array $rule): string
    {
        $insensitive = !empty($rule['case_insensitive']);
        $pattern = (string)$rule['pattern'];
        $path = $insensitive ? 'lower(' . self::PATH . ')' : self::PATH;
        $condition = match ((string)$rule['match_type']) {
            PathRuleStorage::MATCH_EXACT => sprintf(
                '%s eq %s',
                $path,
                $this->quote($insensitive ? mb_strtolower($pattern) : $pattern)
            ),
            PathRuleStorage::MATCH_PREFIX => sprintf(
                'starts_with(%s, %s)',
                $path,
                $this->quote($insensitive ? mb_strtolower($pattern) : $pattern)
            ),
            default => sprintf('%s matches %s', self::PATH, $this->quote(($insensitive ? '(?i)' : '') . $pattern)),
        };
        $exclude = trim((string)($rule['exclude_pattern'] ?? ''));
        if ($exclude !== '') {
            $condition .= sprintf(
                ' and not %s matches %s',
                self::PATH,
                $this->quote(($insensitive ? '(?i)' : '') . $exclude)
            );
        }
        return '(' . $condition . ')';
    }

    /**
     * Quotes a string for a Cloudflare rule expression.
     *
     * @param string $value
     * @return string
     */
    private function quote(string $value): string
    {
        return '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $value) . '"';
    }

    /**
     * Warns when the blocking WAF rule does not exclude the allowlist list.
     *
     * @param string $listName Blocklist name.
     * @return array|null Failed check, or null when there is nothing to warn about.
     * @throws BlockBackendException
     */
    private function checkWafAllowlist(string $listName): ?array
    {
        $allowlist = $this->config->getCloudflareAllowlistName();
        $zoneId = $this->config->getCloudflareZoneId();
        if ($zoneId === '' || $this->client->findList($allowlist) === null) {
            return null;
        }
        foreach ($this->client->getCustomFirewallRules($zoneId) as $rule) {
            $expression = (string)($rule['expression'] ?? '');
            if (($rule['enabled'] ?? true) !== false
                && preg_match('/\$' . preg_quote($listName, '/') . '\b/', $expression)
            ) {
                return preg_match('/not\s+ip\.src\s+in\s+\$' . preg_quote($allowlist, '/') . '\b/', $expression)
                    ? CheckResult::pass(
                        __('Allowlist'),
                        __('The WAF rule excludes the list "%1".', $allowlist),
                        'allowlist'
                    )
                    : CheckResult::fail(__('Allowlist'), __(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'The WAF rule that blocks "$%1" does not exclude the allowlist: add "and not ip.src in $%2" so allowlisted addresses are never blocked at the edge.',
                        $listName,
                        $allowlist
                    ), 'allowlist');
            }
        }
        return null;
    }

    /**
     * Runs the Cloudflare checks: credentials, IP list and WAF rule.
     *
     * @return array
     */
    private function run(): array
    {
        $result = CheckResult::start(['list_id' => null]);
        if (!$this->client->isConfigured()) {
            $result['checks'][] = CheckResult::fail(
                __('Credentials'),
                __('No Cloudflare account id or API token is configured.')
            );
            return $result;
        }
        $name = $this->config->getCloudflareListName();
        try {
            $list = $this->client->findList($name);
            if ($list === null || ($list['kind'] ?? '') !== 'ip') {
                $result['checks'][] = CheckResult::fail(
                    __('IP list'),
                    __(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'The account has no IP list named "%1": create it (Manage Account > Configurations > Lists).',
                        $name
                    )
                );
                return $result;
            }
            $result['list_id'] = (string)$list['id'];
            $result['checks'][] = CheckResult::pass(
                __('IP list'),
                __('The IP list "%1" exists (%2 item(s)).', $name, (int)($list['num_items'] ?? 0))
            );
            $result['checks'][] = $this->checkWafRule($name);
            $allowlistCheck = $this->checkWafAllowlist($name);
            if ($allowlistCheck !== null) {
                $result['checks'][] = $allowlistCheck;
            }
        } catch (BlockBackendException $exception) {
            $result['checks'][] = CheckResult::fail(__('Cloudflare API'), $exception->getMessage());
        }
        return $result;
    }

    /**
     * Checks that an enabled custom WAF rule of the zone blocks the list.
     *
     * @param string $listName
     * @return array
     * @throws BlockBackendException
     */
    private function checkWafRule(string $listName): array
    {
        $zoneId = $this->config->getCloudflareZoneId();
        if ($zoneId === '') {
            return CheckResult::fail(
                __('WAF rule'),
                __('No zone id is configured: it is needed to check that a WAF rule blocks the list.')
            );
        }
        foreach ($this->client->getCustomFirewallRules($zoneId) as $rule) {
            if (($rule['enabled'] ?? true) !== false
                && in_array($rule['action'] ?? '', self::BLOCKING_ACTIONS, true)
                && preg_match('/\$' . preg_quote($listName, '/') . '\b/', (string)($rule['expression'] ?? ''))
            ) {
                return CheckResult::pass(
                    __('WAF rule'),
                    __(
                        'The custom WAF rule "%1" (%2) uses the list.',
                        (string)($rule['description'] ?? $rule['id'] ?? '-'),
                        (string)$rule['action']
                    )
                );
            }
        }
        return CheckResult::fail(__('WAF rule'), __(
            // phpcs:ignore Generic.Files.LineLength.TooLong
            'No enabled custom WAF rule of the zone blocks the list: add one with the expression "ip.src in $%1" and the action Block.',
            $listName
        ));
    }

    /**
     * Returns the settings the cached check depends on.
     *
     * @return array
     */
    private function settings(): array
    {
        return [
            $this->config->getCloudflareAccountId(),
            $this->config->getCloudflareZoneId(),
            $this->config->getCloudflareListName(),
            $this->config->getCloudflareAllowlistName(),
            $this->config->getCloudflareApiBaseUrl(),
        ];
    }
}

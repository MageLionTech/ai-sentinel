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
use MageLion\AiSentinel\Exception\FastlyException;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Fastly\FastlyClient;
use MageLion\AiSentinel\Model\Fastly\Preflight;
use MageLion\AiSentinel\Model\Network\CidrMatcher;
use MageLion\AiSentinel\Model\Storage\MitigationStorage;
use MageLion\AiSentinel\Model\Storage\PathRuleStorage;
use Magento\Framework\Exception\LocalizedException;

/**
 * Fastly edge blocking:
 *  - IPs go to the blocklist Edge ACL (target "fastly_acl"), the entry comment carries the mark;
 *  - rules (bot name, exact user agent, TLS fingerprint, path) go to the rules Edge Dictionary
 *    (target "fastly_dict"), the item value carries the mark.
 * Both are versionless: they apply in seconds, without a new service version. The preflight checks
 * that the active VCL reads them, and the Fastly allowlist ACL is honoured.
 *
 * Allowlist: entries go to the allowlist Edge ACL the blocking snippets already exclude.
 * Path rules: the module writes the content of a dynamic VCL snippet (type recv) created once by hand.
 */
class FastlyBackend implements BlockBackendInterface, AllowlistBackendInterface, PathRuleBackendInterface
{
    public const CODE = 'fastly';

    private const HASH_PREFIX = '# aisentinel-hash: ';

    /**
     * @param Config $config
     * @param FastlyClient $client
     * @param Preflight $preflight
     * @param CidrMatcher $cidrMatcher
     */
    public function __construct(
        private readonly Config $config,
        private readonly FastlyClient $client,
        private readonly Preflight $preflight,
        private readonly CidrMatcher $cidrMatcher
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
        return 'Fastly';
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
        return MitigationStorage::TARGET_FASTLY_ACL;
    }

    /**
     * @inheritDoc
     */
    public function getRuleTarget(): ?string
    {
        return MitigationStorage::TARGET_FASTLY_DICT;
    }

    /**
     * @inheritDoc
     */
    public function check(bool $useCache = true): array
    {
        return $this->preflight->check($useCache);
    }

    /**
     * @inheritDoc
     */
    public function getCachedCheck(): ?array
    {
        return $this->preflight->getCached();
    }

    /**
     * @inheritDoc
     */
    public function assertAddressAllowed(array $target, array $check): void
    {
        $allowlistAclId = $check['allowlist_acl_id'] ?? null;
        if ($allowlistAclId === null) {
            return;
        }
        try {
            $entries = $this->client->listAclEntries((string)$allowlistAclId);
        } catch (FastlyException $exception) {
            throw new LocalizedException(
                __('Could not read the Fastly allowlist: %1', $exception->getMessage())
            );
        }
        foreach ($entries as $entry) {
            if (empty($entry['negated'])
                && $this->cidrMatcher->overlaps((string)$target['cidr'], $this->entryCidr($entry))
            ) {
                throw new LocalizedException(__(
                    '%1 is in the Fastly allowlist ACL (or contains one of its addresses): it is never blocked.',
                    $target['subnet'] !== null ? $target['cidr'] : $target['ip']
                ));
            }
        }
    }

    /**
     * @inheritDoc
     */
    public function getContainer(string $scope, ?array $check): array
    {
        return $scope === self::SCOPE_RULES
            ? ['name' => $this->config->getFastlyRulesDictionary(), 'id' => $check['dictionary_id'] ?? null]
            : ['name' => $this->config->getFastlyBlocklistAcl(), 'id' => $check['acl_id'] ?? null];
    }

    /**
     * @inheritDoc
     */
    public function addAddress(string $containerId, array $target, string $mark): string
    {
        return $this->client->addAclEntry($containerId, (string)$target['ip'], $target['subnet'], $mark);
    }

    /**
     * @inheritDoc
     */
    public function addRule(string $containerId, string $key, string $mark): string
    {
        $this->client->upsertDictionaryItem($containerId, $key, $mark);
        return $key;
    }

    /**
     * @inheritDoc
     */
    public function remove(string $target, string $containerId, string $entryId): bool
    {
        if ($target === MitigationStorage::TARGET_FASTLY_ACL) {
            return $this->client->deleteAclEntry($containerId, $entryId);
        }
        try {
            $this->client->deleteDictionaryItem($containerId, $entryId);
        } catch (FastlyException $exception) {
            // Deleting a key that is not there fails: that is fine, as long as it really is gone.
            if (!in_array($exception->getHttpStatus(), [400, 404], true)
                || $this->dictionaryHasKey($containerId, $entryId)
            ) {
                throw $exception;
            }
            return false;
        }
        return true;
    }

    /**
     * @inheritDoc
     */
    public function listEntries(): array
    {
        if (!$this->client->isConfigured()) {
            return [];
        }
        $lists = [];
        $version = $this->client->getActiveVersion();
        $aclId = $this->client->findAclId($version, $this->config->getFastlyBlocklistAcl());
        if ($aclId !== null) {
            $lists[] = [
                'target' => MitigationStorage::TARGET_FASTLY_ACL,
                'container_id' => $aclId,
                'entries' => array_map(
                    static fn(array $entry): array => [
                        'id' => (string)($entry['id'] ?? ''),
                        'mark' => (string)($entry['comment'] ?? ''),
                    ],
                    $this->client->listAclEntries($aclId)
                ),
            ];
        }
        $dictionaryId = $this->client->findDictionaryId($version, $this->config->getFastlyRulesDictionary());
        if ($dictionaryId !== null) {
            $lists[] = [
                'target' => MitigationStorage::TARGET_FASTLY_DICT,
                'container_id' => $dictionaryId,
                'entries' => array_map(
                    static fn(array $item): array => [
                        'id' => (string)($item['item_key'] ?? ''),
                        'mark' => (string)($item['item_value'] ?? ''),
                    ],
                    $this->client->listDictionaryItems($dictionaryId)
                ),
            ];
        }
        return $lists;
    }

    /**
     * @inheritDoc
     */
    public function checkAllowlist(): array
    {
        $name = $this->config->getFastlyAllowlistAcl();
        if ($name === '') {
            return ['ok' => false, 'name' => '-', 'id' => null, 'detail' => (string)__(
                'No Fastly allowlist ACL is configured (Mitigation Guide > Fastly Allowlist Edge ACL).'
            )];
        }
        if (!$this->client->isConfigured()) {
            return ['ok' => false, 'name' => $name, 'id' => null, 'detail' => (string)__(
                'The Fastly service id or API token is not configured.'
            )];
        }
        $aclId = $this->client->findAclId($this->client->getActiveVersion(), $name);
        return $aclId === null
            ? ['ok' => false, 'name' => $name, 'id' => null, 'detail' => (string)__(
                'The Edge ACL "%1" does not exist in the active version.',
                $name
            )]
            : ['ok' => true, 'name' => $name, 'id' => $aclId, 'detail' => (string)__(
                'The Edge ACL "%1" exists.',
                $name
            )];
    }

    /**
     * @inheritDoc
     */
    public function addAllowlistEntry(string $containerId, string $cidr, string $mark): string
    {
        [$ip, $prefix] = explode('/', $cidr) + [1 => null];
        $single = $prefix === null || (int)$prefix === (str_contains($ip, ':') ? 128 : 32);
        return $this->client->addAclEntry($containerId, $ip, $single ? null : (int)$prefix, $mark);
    }

    /**
     * @inheritDoc
     */
    public function removeAllowlistEntry(string $containerId, string $entryId): bool
    {
        return $this->client->deleteAclEntry($containerId, $entryId);
    }

    /**
     * @inheritDoc
     */
    public function listAllowlistEntries(string $containerId): array
    {
        $entries = [];
        foreach ($this->client->listAclEntries($containerId) as $entry) {
            if (empty($entry['negated'])) {
                $entries[] = [
                    'id' => (string)($entry['id'] ?? ''),
                    'cidr' => $this->entryCidr($entry),
                    'mark' => (string)($entry['comment'] ?? ''),
                ];
            }
        }
        return $entries;
    }

    /**
     * @inheritDoc
     */
    public function checkPathRules(): array
    {
        try {
            $snippet = $this->findPathRulesSnippet();
            $content = $this->client->getDynamicSnippetContent((string)$snippet['id']);
        } catch (LocalizedException $exception) {
            return ['ok' => false, 'detail' => $exception->getMessage(), 'published_hash' => null];
        }
        $hash = preg_match('/^' . preg_quote(self::HASH_PREFIX, '/') . '(\S+)/m', $content, $matches)
            ? $matches[1]
            : null;
        return ['ok' => true, 'published_hash' => $hash, 'detail' => (string)__(
            'The dynamic VCL snippet "%1" exists.',
            $snippet['name']
        )];
    }

    /**
     * @inheritDoc
     */
    public function validatePathRule(array $rule): void
    {
        foreach ([(string)$rule['pattern'], (string)($rule['exclude_pattern'] ?? '')] as $value) {
            if (str_contains($value, '"}') || preg_match('/[\x00-\x1f\x7f]/', $value)) {
                throw new LocalizedException(__(
                    'Fastly path rules cannot contain line breaks, control characters or the sequence "}.'
                ));
            }
        }
    }

    /**
     * @inheritDoc
     */
    public function publishPathRules(array $rules, bool $exemptAllowlist, string $hash): void
    {
        $snippet = $this->findPathRulesSnippet();
        $lines = [
            self::HASH_PREFIX . $hash,
            '# Managed by MageLion AI Sentinel (Path rules): changes made here are overwritten.',
        ];
        $everyone = [];
        $exempted = [];
        foreach ($rules as $rule) {
            $this->validatePathRule($rule);
            $exempt = (bool)($rule['allowlist_exempt'] ?? $exemptAllowlist);
            $lines[] = sprintf(
                '# #%d %s (%s)',
                (int)$rule['rule_id'],
                $this->cleanComment((string)$rule['name']),
                $exempt ? 'allowlist skips it' : 'everyone'
            );
            if ($exempt) {
                $exempted[] = $this->buildCondition($rule);
            } else {
                $everyone[] = $this->buildCondition($rule);
            }
        }
        $guard = 'req.restarts == 0 && fastly.ff.visits_this_service == 0';
        $allowlist = $this->config->getFastlyAllowlistAcl();
        $groups = [
            [$guard, $everyone],
            [$allowlist !== '' ? $guard . ' && !(client.ip ~ ' . $allowlist . ')' : $guard, $exempted],
        ];
        foreach ($groups as [$condition, $conditions]) {
            if ($conditions === []) {
                continue;
            }
            $lines[] = 'if (' . $condition . ') {';
            $lines[] = '  if (';
            $lines[] = '    ' . implode("\n    || ", $conditions);
            $lines[] = '  ) {';
            $lines[] = '    error 403 "Forbidden";';
            $lines[] = '  }';
            $lines[] = '}';
        }
        $this->client->updateDynamicSnippet((string)$snippet['id'], implode("\n", $lines) . "\n");
    }

    /**
     * Finds the dynamic snippet the path rules are written to.
     *
     * @return array The snippet.
     * @throws LocalizedException When it does not exist or is not dynamic.
     */
    private function findPathRulesSnippet(): array
    {
        $name = $this->config->getFastlyPathRulesSnippet();
        if (!$this->client->isConfigured()) {
            throw new BlockBackendException(__('The Fastly service id or API token is not configured.'));
        }
        $snippet = $this->client->findSnippet($this->client->getActiveVersion(), $name);
        if ($snippet === null) {
            throw new BlockBackendException(__(
                // phpcs:ignore Generic.Files.LineLength.TooLong
                'The VCL snippet "%1" does not exist in the active version: create it once as a dynamic snippet of type "recv" (see docs/fastly/magelion_path_rules.vcl).',
                $name
            ));
        }
        if (empty($snippet['dynamic']) || (string)$snippet['dynamic'] === '0') {
            throw new BlockBackendException(__(
                'The VCL snippet "%1" is not dynamic: the module can only update dynamic snippets.',
                $name
            ));
        }
        return $snippet;
    }

    /**
     * Builds the VCL condition of a path rule.
     *
     * @param array $rule
     * @return string
     */
    private function buildCondition(array $rule): string
    {
        $insensitive = !empty($rule['case_insensitive']);
        $pattern = (string)$rule['pattern'];
        $path = $insensitive ? 'std.tolower(req.url.path)' : 'req.url.path';
        $condition = match ((string)$rule['match_type']) {
            PathRuleStorage::MATCH_EXACT => sprintf(
                '%s == {"%s"}',
                $path,
                $insensitive ? mb_strtolower($pattern) : $pattern
            ),
            PathRuleStorage::MATCH_PREFIX => sprintf(
                'std.prefixof(%s, {"%s"})',
                $path,
                $insensitive ? mb_strtolower($pattern) : $pattern
            ),
            default => sprintf('req.url.path ~ {"%s%s"}', $insensitive ? '(?i)' : '', $pattern),
        };
        $exclude = trim((string)($rule['exclude_pattern'] ?? ''));
        if ($exclude !== '') {
            $condition .= sprintf(' && req.url.path !~ {"%s%s"}', $insensitive ? '(?i)' : '', $exclude);
        }
        return '(' . $condition . ')';
    }

    /**
     * Makes a rule name safe for a VCL comment line.
     *
     * @param string $comment
     * @return string
     */
    private function cleanComment(string $comment): string
    {
        return trim((string)preg_replace('/[\x00-\x1f\x7f]+/', ' ', $comment));
    }

    /**
     * Tells whether the rules dictionary still contains the given key.
     *
     * @param string $dictionaryId
     * @param string $key
     * @return bool
     * @throws FastlyException
     */
    private function dictionaryHasKey(string $dictionaryId, string $key): bool
    {
        return in_array($key, array_column($this->client->listDictionaryItems($dictionaryId), 'item_key'), true);
    }

    /**
     * Returns the address of a Fastly ACL entry in CIDR notation.
     *
     * @param array $entry Fastly ACL entry.
     * @return string "ip" or "ip/subnet" ("" when the entry has no address: it never overlaps anything).
     */
    private function entryCidr(array $entry): string
    {
        $ip = (string)($entry['ip'] ?? '');
        return $ip === '' || !isset($entry['subnet']) ? $ip : $ip . '/' . $entry['subnet'];
    }
}

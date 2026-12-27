<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation\Backend;

use MageLion\AiSentinel\Api\BlockBackendInterface;
use MageLion\AiSentinel\Exception\FastlyException;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Fastly\FastlyClient;
use MageLion\AiSentinel\Model\Fastly\Preflight;
use MageLion\AiSentinel\Model\Network\CidrMatcher;
use MageLion\AiSentinel\Model\Storage\MitigationStorage;
use Magento\Framework\Exception\LocalizedException;

/**
 * Fastly edge blocking:
 *  - IPs go to the blocklist Edge ACL (target "fastly_acl"), the entry comment carries the mark;
 *  - rules (bot name, exact user agent, TLS fingerprint, path) go to the rules Edge Dictionary
 *    (target "fastly_dict"), the item value carries the mark.
 * Both are versionless: they apply in seconds, without a new service version. The preflight checks
 * that the active VCL reads them, and the Fastly allowlist ACL is honoured.
 */
class FastlyBackend implements BlockBackendInterface
{
    public const CODE = 'fastly';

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

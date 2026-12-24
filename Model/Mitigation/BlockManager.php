<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation;

use MageLion\AiSentinel\Exception\BlockConfirmationRequiredException;
use MageLion\AiSentinel\Exception\FastlyException;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Audit\AuditLogger;
use MageLion\AiSentinel\Model\Fastly\FastlyClient;
use MageLion\AiSentinel\Model\Fastly\Preflight;
use MageLion\AiSentinel\Model\Network\CidrMatcher;
use MageLion\AiSentinel\Model\Storage\MitigationStorage;
use Magento\Framework\Exception\LocalizedException;
use Psr\Log\LoggerInterface;

/**
 * Applies and removes blocks in Fastly with a TTL, and keeps the module's record in sync:
 *  - IPs go to the blocklist Edge ACL (target "fastly_acl");
 *  - rules (bot name, exact user agent, TLS fingerprint, path) go to the rules Edge Dictionary
 *    (target "fastly_dict"), e.g. an aggressive crawler that rotates addresses but keeps its name.
 * Both are versionless in Fastly: they apply in seconds, without a new service version.
 *
 * Every block passes the safeguards, re-runs the preflight (never writes something no VCL reads),
 * reserves its value locally first (no duplicates), and is marked "aisentinel:<id>" (ACL entry
 * comment / dictionary item value). The module only modifies or deletes what carries that mark.
 * Used by the admin and the CLI (manual) and, later, by the automatic blocking.
 */
class BlockManager
{
    public const COMMENT_PREFIX = 'aisentinel:';
    private const EXPIRE_BATCH = 50;

    /**
     * @param Config $config
     * @param FastlyClient $client
     * @param Preflight $preflight
     * @param BlockSafeguards $safeguards
     * @param MitigationStorage $storage
     * @param CidrMatcher $cidrMatcher
     * @param AuditLogger $auditLogger
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly Config $config,
        private readonly FastlyClient $client,
        private readonly Preflight $preflight,
        private readonly BlockSafeguards $safeguards,
        private readonly MitigationStorage $storage,
        private readonly CidrMatcher $cidrMatcher,
        private readonly AuditLogger $auditLogger,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Blocks an address in the blocklist ACL.
     *
     * @param string $address IP (or IPv6 /64).
     * @param int $ttlHours
     * @param int|null $alertId
     * @param string $reason
     * @param string $actor "admin:<user>", "cli"...
     * @param bool $confirmed The human confirmed the warnings (recent orders).
     * @param string $origin "manual" or "auto".
     * @return array The block row (new or extended).
     * @throws BlockConfirmationRequiredException When a warning needs confirmation.
     * @throws LocalizedException When the block is not allowed or Fastly failed.
     */
    public function block(
        string $address,
        int $ttlHours,
        ?int $alertId,
        string $reason,
        string $actor,
        bool $confirmed = false,
        string $origin = 'manual'
    ): array {
        $this->assertEnabled();
        $target = $this->safeguards->normalize($address);
        $orders = $this->checkAddress($target, $confirmed);
        $data = $this->baseData(MitigationStorage::TARGET_FASTLY_ACL, $target['cidr'], $ttlHours, $alertId, $reason, $actor, $origin);
        if (($existing = $this->storage->findActive($data['target'], $data['value'])) !== null) {
            return $this->extend($existing, $data['expires_at'], $actor);
        }
        $preflight = $this->preflight->check(false);
        if (!$preflight['ok']) {
            throw new LocalizedException(__('Fastly is not ready to block addresses: %1', $this->describeFailures($preflight, 'ip')));
        }
        $this->assertNotInFastlyAllowlist($target, $preflight['allowlist_acl_id']);
        $data += ['acl_name' => $this->config->getFastlyBlocklistAcl(), 'acl_id' => $preflight['acl_id']];
        $note = $orders > 0 ? sprintf(' (confirmed despite %d recent order(s))', $orders) : '';
        return $this->reserveAndWrite($data, $note, function (int $mitigationId, string $mark) use ($target, $data): string {
            return $this->client->addAclEntry((string)$data['acl_id'], $target['ip'], $target['subnet'], $mark);
        });
    }

    /**
     * Dry run of an automatic block: same local safeguards as block() (address, internal ranges,
     * allowlist, recent orders), recorded as "dry_run", nothing written to Fastly. Works even while
     * one-click blocking is disabled, so decisions can be reviewed before enabling anything.
     *
     * @param string $address
     * @param int $ttlHours
     * @param int|null $alertId
     * @param string $reason
     * @param string $actor
     * @return array The dry-run record (a recent one for the same address is reused).
     * @throws BlockConfirmationRequiredException When the address has recent orders.
     * @throws LocalizedException When the address could never be blocked.
     */
    public function simulate(string $address, int $ttlHours, ?int $alertId, string $reason, string $actor): array
    {
        $target = $this->safeguards->normalize($address);
        $this->checkAddress($target, false);
        $data = $this->baseData(MitigationStorage::TARGET_FASTLY_ACL, $target['cidr'], $ttlHours, $alertId, $reason, $actor, MitigationStorage::ORIGIN_AUTO);
        return $this->recordDryRun($data + ['acl_name' => $this->config->getFastlyBlocklistAcl()], $ttlHours);
    }

    /**
     * Dry run of an automatic rule block (bot name, user agent, path): same checks as blockRule(),
     * where a rule needing a human confirmation is refused, recorded as "dry_run".
     *
     * @param string $kind
     * @param string $value
     * @param int $ttlHours
     * @param int|null $alertId
     * @param string $reason
     * @param string $actor
     * @return array
     * @throws LocalizedException
     */
    public function simulateRule(string $kind, string $value, int $ttlHours, ?int $alertId, string $reason, string $actor): array
    {
        $rule = $this->safeguards->normalizeRule($kind, $value);
        $warning = $this->safeguards->getRuleWarning($rule);
        if ($warning !== null) {
            throw new BlockConfirmationRequiredException(__('%1 Confirm to block it anyway.', $warning));
        }
        $data = $this->baseData(MitigationStorage::TARGET_FASTLY_DICT, $rule['key'], $ttlHours, $alertId, $reason, $actor, MitigationStorage::ORIGIN_AUTO);
        return $this->recordDryRun($data + ['acl_name' => $this->config->getFastlyRulesDictionary()], $ttlHours);
    }

    /**
     * @param array $data
     * @param int $ttlHours
     * @return array The record (a recent dry run of the same value is reused).
     */
    private function recordDryRun(array $data, int $ttlHours): array
    {
        $recent = $this->storage->findRecentDryRun($data['target'], $data['value'], $this->clampTtl($ttlHours) * 3600);
        if ($recent !== null) {
            return $recent;
        }
        $mitigationId = $this->storage->insertRecord($data + [
            'status' => MitigationStorage::STATUS_DRY_RUN,
            'repeat_count' => $this->storage->countPrevious($data['target'], $data['value']) + 1,
        ]);
        $block = (array)$this->storage->load($mitigationId);
        $this->audit('block.simulated', sprintf('%s would have been blocked until %s UTC (dry run)', $data['value'], $data['expires_at']), $block, $data['actor']);
        return $block;
    }

    /**
     * Blocks a user agent, bot name, TLS fingerprint or path in the rules dictionary.
     *
     * @param string $kind One of the BlockRule constants.
     * @param string $value
     * @param int $ttlHours
     * @param int|null $alertId
     * @param string $reason
     * @param string $actor
     * @param bool $confirmed The human confirmed the warning (search engine, fingerprint...).
     * @param string $origin
     * @return array The block row (new or extended).
     * @throws BlockConfirmationRequiredException
     * @throws LocalizedException
     */
    public function blockRule(
        string $kind,
        string $value,
        int $ttlHours,
        ?int $alertId,
        string $reason,
        string $actor,
        bool $confirmed = false,
        string $origin = 'manual'
    ): array {
        $this->assertEnabled();
        $rule = $this->safeguards->normalizeRule($kind, $value);
        $warning = $this->safeguards->getRuleWarning($rule);
        if ($warning !== null && !$confirmed) {
            throw new BlockConfirmationRequiredException(__('%1 Confirm to block it anyway.', $warning));
        }
        $data = $this->baseData(MitigationStorage::TARGET_FASTLY_DICT, $rule['key'], $ttlHours, $alertId, $reason, $actor, $origin);
        if (($existing = $this->storage->findActive($data['target'], $data['value'])) !== null) {
            return $this->extend($existing, $data['expires_at'], $actor);
        }
        $preflight = $this->preflight->check(false);
        if (!$preflight['rules_ok']) {
            throw new LocalizedException(__('Fastly is not ready to block rules: %1', $this->describeFailures($preflight, 'rules')));
        }
        $data += ['acl_name' => $this->config->getFastlyRulesDictionary(), 'acl_id' => $preflight['dictionary_id']];
        $note = $warning !== null ? ' (confirmed despite the warning)' : '';
        return $this->reserveAndWrite($data, $note, function (int $mitigationId, string $mark) use ($data): string {
            $this->client->upsertDictionaryItem((string)$data['acl_id'], $data['value'], $mark);
            return $data['value'];
        });
    }

    /**
     * @param int $mitigationId
     * @param string $actor
     * @return array The revoked block row.
     * @throws LocalizedException
     */
    public function unblock(int $mitigationId, string $actor): array
    {
        $block = $this->storage->load($mitigationId);
        if ($block === null || $block['status'] !== MitigationStorage::STATUS_ACTIVE) {
            throw new LocalizedException(__('Block #%1 is not active.', $mitigationId));
        }
        try {
            $existed = $this->removeEntry($block);
        } catch (FastlyException $exception) {
            $this->storage->update($mitigationId, ['error_message' => $exception->getMessage()]);
            throw new LocalizedException(__('Fastly could not remove the block: %1', $exception->getMessage()));
        }
        $this->storage->close($mitigationId, MitigationStorage::STATUS_REVOKED, [
            'revoked_at' => gmdate('Y-m-d H:i:s'),
            'revoked_by' => mb_substr($actor, 0, 128),
            'error_message' => $existed ? null : 'It was already gone from Fastly.',
        ]);
        $this->audit('block.revoked', sprintf('%s unblocked by %s', $block['value'], $actor), $block, $actor);
        return (array)$this->storage->load($mitigationId);
    }

    /**
     * Removes the blocks whose TTL is over. A failed removal stays active and is retried next time.
     *
     * @return int Blocks expired.
     */
    public function expireDue(): int
    {
        $expired = 0;
        foreach ($this->storage->findExpired(self::EXPIRE_BATCH) as $block) {
            try {
                $this->removeEntry($block);
            } catch (FastlyException $exception) {
                $this->storage->update((int)$block['mitigation_id'], ['error_message' => $exception->getMessage()]);
                $this->logger->error(sprintf('Could not expire block #%d (%s): %s', $block['mitigation_id'], $block['value'], $exception->getMessage()));
                continue;
            }
            $this->storage->close((int)$block['mitigation_id'], MitigationStorage::STATUS_EXPIRED, ['error_message' => null]);
            $this->audit('block.expired', sprintf('%s unblocked: the block expired', $block['value']), $block, AuditLogger::ACTOR_CRON);
            $expired++;
        }
        return $expired;
    }

    /**
     * Compares the module's active blocks with what it owns in Fastly (ACL entries and dictionary
     * items marked "aisentinel:<id>"):
     *  - an active block whose entry is gone (removed by hand in Fastly) is closed as revoked;
     *  - an entry of the module whose block already ended (a failed removal) is removed;
     *  - an entry with the module's mark but no known block is only reported, never touched.
     *
     * @return array{checked: int, closed: int, removed: int, unknown: int}
     * @throws FastlyException
     */
    public function reconcile(): array
    {
        $summary = ['checked' => 0, 'closed' => 0, 'removed' => 0, 'unknown' => 0];
        if (!$this->config->isFastlyBlockEnabled() || !$this->client->isConfigured()) {
            return $summary;
        }
        $version = $this->client->getActiveVersion();
        $aclId = $this->client->findAclId($version, $this->config->getFastlyBlocklistAcl());
        if ($aclId !== null) {
            $owned = $this->ownedMarks($this->client->listAclEntries($aclId), 'comment', 'id');
            $summary = $this->sum($summary, $this->reconcileTarget(MitigationStorage::TARGET_FASTLY_ACL, $aclId, $owned));
        }
        $dictionaryId = $this->client->findDictionaryId($version, $this->config->getFastlyRulesDictionary());
        if ($dictionaryId !== null) {
            $owned = $this->ownedMarks($this->client->listDictionaryItems($dictionaryId), 'item_value', 'item_key');
            $summary = $this->sum($summary, $this->reconcileTarget(MitigationStorage::TARGET_FASTLY_DICT, $dictionaryId, $owned));
        }
        return $summary;
    }

    /**
     * @param string $target
     * @param string $containerId ACL or dictionary id.
     * @param array $owned Entry id / item key by block id.
     * @return array{checked: int, closed: int, removed: int, unknown: int}
     * @throws FastlyException
     */
    private function reconcileTarget(string $target, string $containerId, array $owned): array
    {
        $summary = ['checked' => count($owned), 'closed' => 0, 'removed' => 0, 'unknown' => 0];
        foreach ($this->storage->findAllActive($target) as $block) {
            if (!isset($owned[(int)$block['mitigation_id']]) && $block['acl_id'] === $containerId) {
                $this->storage->close((int)$block['mitigation_id'], MitigationStorage::STATUS_REVOKED, [
                    'revoked_at' => gmdate('Y-m-d H:i:s'),
                    'revoked_by' => 'fastly (removed outside AI Sentinel)',
                ]);
                $this->audit('block.reconciled', sprintf('%s: it was removed from Fastly outside AI Sentinel', $block['value']), $block, AuditLogger::ACTOR_CRON);
                $summary['closed']++;
            }
        }
        $blocks = $this->storage->loadMany(array_keys($owned));
        foreach ($owned as $mitigationId => $entryId) {
            $block = $blocks[$mitigationId] ?? null;
            if ($block === null) {
                $this->logger->warning(sprintf('Fastly %s entry "%s" is marked as block #%d, which does not exist; left untouched.', $target, $entryId, $mitigationId));
                $summary['unknown']++;
            } elseif ($block['status'] !== MitigationStorage::STATUS_ACTIVE) {
                $this->deleteFromContainer($target, $containerId, (string)$entryId);
                $this->audit('block.reconciled', sprintf('%s: leftover Fastly entry removed (block %s)', $block['value'], $block['status']), $block, AuditLogger::ACTOR_CRON);
                $summary['removed']++;
            }
        }
        return $summary;
    }

    /**
     * @param array $data Block row data, with target, value, acl_id...
     * @param string $note Extra text for the audit.
     * @param callable $write fn(int $mitigationId, string $mark): string Writes to Fastly, returns the entry id.
     * @return array
     * @throws LocalizedException
     */
    private function reserveAndWrite(array $data, string $note, callable $write): array
    {
        $data['repeat_count'] = $this->storage->countPrevious($data['target'], $data['value']) + 1;
        $mitigationId = $this->storage->reserve($data);
        if ($mitigationId === null) {
            // Someone else blocked it a moment ago.
            $existing = $this->storage->findActive($data['target'], $data['value']);
            if ($existing === null) {
                throw new LocalizedException(__('It is being blocked by someone else; try again.'));
            }
            return $this->extend($existing, $data['expires_at'], $data['actor']);
        }
        // No expiry date in the mark: the block can be extended, and the module's record is the source of truth.
        $mark = sprintf('%s%d alert #%s %s', self::COMMENT_PREFIX, $mitigationId, $data['alert_id'] ?? '-', gmdate('Y-m-d'));
        try {
            $entryId = $write($mitigationId, $mark);
        } catch (FastlyException $exception) {
            $this->storage->close($mitigationId, MitigationStorage::STATUS_FAILED, ['error_message' => $exception->getMessage()]);
            $this->audit('block.failed', sprintf('Block of %s failed: %s', $data['value'], $exception->getMessage()), $data + ['mitigation_id' => $mitigationId], $data['actor']);
            throw new LocalizedException(__('Fastly could not apply the block: %1', $exception->getMessage()));
        }
        $this->storage->update($mitigationId, ['status' => MitigationStorage::STATUS_ACTIVE, 'entry_id' => $entryId]);
        $block = (array)$this->storage->load($mitigationId);
        $this->audit(
            'block.applied',
            sprintf('%s blocked in Fastly until %s UTC by %s%s', $data['value'], $data['expires_at'], $data['actor'], $note),
            $block,
            $data['actor']
        );
        return $block;
    }

    /**
     * @param string $target
     * @param string $value
     * @param int $ttlHours
     * @param int|null $alertId
     * @param string $reason
     * @param string $actor
     * @param string $origin
     * @return array
     */
    private function baseData(string $target, string $value, int $ttlHours, ?int $alertId, string $reason, string $actor, string $origin): array
    {
        return [
            'alert_id' => $alertId,
            'target' => $target,
            'value' => $value,
            'origin' => $origin,
            'actor' => mb_substr($actor, 0, 128),
            'reason' => mb_substr(trim($reason), 0, 512) ?: null,
            'expires_at' => gmdate('Y-m-d H:i:s', time() + $this->clampTtl($ttlHours) * 3600),
        ];
    }

    /**
     * @return void
     * @throws LocalizedException
     */
    private function assertEnabled(): void
    {
        if (!$this->config->isFastlyBlockEnabled()) {
            throw new LocalizedException(__('Blocking in Fastly is disabled in the configuration.'));
        }
    }

    /**
     * @param array $target As returned by BlockSafeguards::normalize().
     * @param bool $confirmed
     * @return int Recent orders of the address (confirmed by the human if > 0).
     * @throws LocalizedException
     */
    private function checkAddress(array $target, bool $confirmed): int
    {
        $ip = (string)$target['ip'];
        $this->safeguards->assertBlockable($ip);
        if ($target['subnet'] !== null) {
            // A range is checked as a whole, and recent orders cannot be checked for it: a human must confirm.
            $this->safeguards->assertRangeBlockable((string)$target['cidr']);
            if (!$confirmed) {
                throw new BlockConfirmationRequiredException(__(
                    '%1 is a whole network: every host in it is blocked and recent orders cannot be checked for a range. Confirm to block it anyway.',
                    $target['cidr']
                ));
            }
            return 0;
        }
        $orders = $this->safeguards->countRecentOrders($ip);
        if ($orders > 0 && !$confirmed) {
            throw new BlockConfirmationRequiredException(__(
                '%1 placed %2 order(s) in the last %3 days: it may be a customer (or a shared office network). Confirm to block it anyway.',
                $ip,
                $orders,
                $this->config->getRecentOrdersDays()
            ));
        }
        return $orders;
    }

    /**
     * @param array $block
     * @param string $expiresAt
     * @param string $actor
     * @return array
     */
    private function extend(array $block, string $expiresAt, string $actor): array
    {
        if ($block['status'] === MitigationStorage::STATUS_ACTIVE && $expiresAt > $block['expires_at']) {
            $this->storage->update((int)$block['mitigation_id'], ['expires_at' => $expiresAt]);
            $this->audit('block.extended', sprintf('%s: block extended until %s UTC by %s', $block['value'], $expiresAt, $actor), $block, $actor);
        }
        return (array)$this->storage->load((int)$block['mitigation_id']);
    }

    /**
     * @param array $block
     * @return bool False if it was already gone from Fastly.
     * @throws FastlyException
     */
    private function removeEntry(array $block): bool
    {
        if (empty($block['acl_id']) || empty($block['entry_id'])) {
            return false;
        }
        return $this->deleteFromContainer((string)$block['target'], (string)$block['acl_id'], (string)$block['entry_id']);
    }

    /**
     * @param string $target
     * @param string $containerId
     * @param string $entryId ACL entry id or dictionary item key.
     * @return bool False if it was already gone.
     * @throws FastlyException
     */
    private function deleteFromContainer(string $target, string $containerId, string $entryId): bool
    {
        if ($target === MitigationStorage::TARGET_FASTLY_ACL) {
            return $this->client->deleteAclEntry($containerId, $entryId);
        }
        try {
            $this->client->deleteDictionaryItem($containerId, $entryId);
        } catch (FastlyException $exception) {
            // Deleting a key that is not there fails: that is fine, as long as it really is gone.
            if (!in_array($exception->getHttpStatus(), [400, 404], true) || $this->dictionaryHasKey($containerId, $entryId)) {
                throw $exception;
            }
            return false;
        }
        return true;
    }

    /**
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
     * @param array $target As returned by BlockSafeguards::normalize(); a range must not contain any allowlisted address.
     * @param string|null $allowlistAclId
     * @return void
     * @throws LocalizedException
     */
    private function assertNotInFastlyAllowlist(array $target, ?string $allowlistAclId): void
    {
        if ($allowlistAclId === null) {
            return;
        }
        try {
            $entries = $this->client->listAclEntries($allowlistAclId);
        } catch (FastlyException $exception) {
            throw new LocalizedException(__('Could not read the Fastly allowlist: %1', $exception->getMessage()));
        }
        foreach ($entries as $entry) {
            if (empty($entry['negated']) && $this->cidrMatcher->overlaps((string)$target['cidr'], $this->entryCidr($entry))) {
                throw new LocalizedException(__(
                    '%1 is in the Fastly allowlist ACL (or contains one of its addresses): it is never blocked.',
                    $target['subnet'] !== null ? $target['cidr'] : $target['ip']
                ));
            }
        }
    }

    /**
     * @param array $entry Fastly ACL entry.
     * @return string "ip" or "ip/subnet" ("" when the entry has no address: it never overlaps anything).
     */
    private function entryCidr(array $entry): string
    {
        $ip = (string)($entry['ip'] ?? '');
        return $ip === '' || !isset($entry['subnet']) ? $ip : $ip . '/' . $entry['subnet'];
    }

    /**
     * @param array[] $entries ACL entries or dictionary items.
     * @param string $markField Field holding the "aisentinel:<id>" mark.
     * @param string $idField Field identifying the entry (ACL entry id, dictionary item key).
     * @return array Entry id by block id, for the entries written by this module.
     */
    private function ownedMarks(array $entries, string $markField, string $idField): array
    {
        $owned = [];
        foreach ($entries as $entry) {
            if (preg_match('/^' . preg_quote(self::COMMENT_PREFIX, '/') . '(\d+)\b/', (string)($entry[$markField] ?? ''), $matches)) {
                $owned[(int)$matches[1]] = (string)($entry[$idField] ?? '');
            }
        }
        return $owned;
    }

    /**
     * @param array $summary
     * @param array $add
     * @return array
     */
    private function sum(array $summary, array $add): array
    {
        foreach ($add as $key => $value) {
            $summary[$key] += $value;
        }
        return $summary;
    }

    /**
     * @param int $ttlHours
     * @return int
     */
    private function clampTtl(int $ttlHours): int
    {
        return min(max(1, $ttlHours), $this->config->getBlockMaxTtlDays() * 24);
    }

    /**
     * @param array $preflight
     * @param string $scope "ip" or "rules".
     * @return string
     */
    private function describeFailures(array $preflight, string $scope): string
    {
        $failed = array_filter(
            $preflight['checks'],
            static fn(array $check): bool => !$check['ok'] && in_array($check['scope'] ?? 'common', ['common', $scope], true)
        );
        return implode(' ', array_map(static fn(array $check): string => $check['detail'], $failed));
    }

    /**
     * @param string $action
     * @param string $message
     * @param array $block
     * @param string $actor
     * @return void
     */
    private function audit(string $action, string $message, array $block, string $actor): void
    {
        $this->auditLogger->log(
            $action,
            $message,
            AuditLogger::ENTITY_MITIGATION,
            isset($block['mitigation_id']) ? (int)$block['mitigation_id'] : null,
            ['alert_id' => $block['alert_id'] ?? null, 'value' => $block['value'] ?? null, 'expires_at' => $block['expires_at'] ?? null],
            mb_substr($actor, 0, 128)
        );
    }
}

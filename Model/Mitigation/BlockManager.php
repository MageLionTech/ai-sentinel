<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation;

use MageLion\AiSentinel\Api\BlockBackendInterface;
use MageLion\AiSentinel\Exception\BlockBackendException;
use MageLion\AiSentinel\Exception\BlockConfirmationRequiredException;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Audit\AuditLogger;
use MageLion\AiSentinel\Model\Mitigation\Backend\BlockBackendPool;
use MageLion\AiSentinel\Model\Storage\MitigationStorage;
use Magento\Framework\Exception\LocalizedException;
use Psr\Log\LoggerInterface;

/**
 * Applies and removes blocks with a TTL in the configured block backend (Fastly, nginx, Cloudflare
 * or one added by an extension module, see BlockBackendInterface), and keeps the module's record in
 * sync:
 *  - IPs go to the backend's address list (e.g. the Fastly blocklist Edge ACL);
 *  - rules (bot name, exact user agent, TLS fingerprint, path), when the backend supports them, go
 *    to its rules list (e.g. the Fastly rules Edge Dictionary).
 *
 * Every block passes the safeguards, re-runs the backend check (never writes something nothing
 * reads), reserves its value locally first (no duplicates), and is marked "aisentinel:<id>". The
 * module only modifies or deletes what carries that mark. Blocks written by a backend that is no
 * longer the configured one are still expired, revoked and reconciled through it.
 * Used by the admin and the CLI (manual) and by the automatic blocking.
 */
class BlockManager
{
    public const COMMENT_PREFIX = 'aisentinel:';
    private const EXPIRE_BATCH = 50;

    /**
     * @param Config $config
     * @param BlockBackendPool $backendPool
     * @param BlockSafeguards $safeguards
     * @param MitigationStorage $storage
     * @param AuditLogger $auditLogger
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly Config $config,
        private readonly BlockBackendPool $backendPool,
        private readonly BlockSafeguards $safeguards,
        private readonly MitigationStorage $storage,
        private readonly AuditLogger $auditLogger,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Returns the configured block backend.
     *
     * @return BlockBackendInterface The configured backend, where new blocks go.
     * @throws LocalizedException When it is not registered.
     */
    public function getBackend(): BlockBackendInterface
    {
        return $this->backendPool->getActive();
    }

    /**
     * Returns the target of IP blocks in the configured backend.
     *
     * @return string Stored target of IP blocks in the configured backend.
     * @throws LocalizedException
     */
    public function getIpTarget(): string
    {
        return $this->getBackend()->getIpTarget();
    }

    /**
     * Returns the target of rule blocks in the configured backend, if it supports rules.
     *
     * @return string|null Stored target of rule blocks in the configured backend; null when it only blocks addresses.
     * @throws LocalizedException
     */
    public function getRuleTarget(): ?string
    {
        return $this->getBackend()->getRuleTarget();
    }

    /**
     * Blocks an address in the backend's address list.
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
     * @throws LocalizedException When the block is not allowed or the backend failed.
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
        $backend = $this->getBackend();
        $target = $this->safeguards->normalize($address);
        $orders = $this->checkAddress($target, $confirmed);
        $data = $this->baseData(
            $backend->getIpTarget(),
            $target['cidr'],
            $ttlHours,
            $alertId,
            $reason,
            $actor,
            $origin
        );
        if (($existing = $this->storage->findActive($data['target'], $data['value'])) !== null) {
            return $this->extend($existing, $data['expires_at'], $actor);
        }
        $check = $backend->check(false);
        if (!$check['ok']) {
            throw new LocalizedException(__(
                '%1 is not ready to block addresses: %2',
                $backend->getLabel(),
                $this->describeFailures($check, 'ip')
            ));
        }
        $backend->assertAddressAllowed($target, $check);
        $container = $backend->getContainer(BlockBackendInterface::SCOPE_IP, $check);
        $data += ['acl_name' => $container['name'], 'acl_id' => $container['id']];
        $note = $orders > 0 ? sprintf(' (confirmed despite %d recent order(s))', $orders) : '';
        return $this->reserveAndWrite(
            $backend,
            $data,
            $note,
            static function (int $mitigationId, string $mark) use ($backend, $target, $data): string {
                return $backend->addAddress((string)$data['acl_id'], $target, $mark);
            }
        );
    }

    /**
     * Dry run of an automatic block: same local safeguards as block() (address, internal ranges,
     * allowlist, recent orders), recorded as "dry_run", nothing written to the backend. Works even while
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
        $backend = $this->getBackend();
        $target = $this->safeguards->normalize($address);
        $this->checkAddress($target, false);
        $data = $this->baseData(
            $backend->getIpTarget(),
            $target['cidr'],
            $ttlHours,
            $alertId,
            $reason,
            $actor,
            MitigationStorage::ORIGIN_AUTO
        );
        return $this->recordDryRun(
            $data + ['acl_name' => $backend->getContainer(BlockBackendInterface::SCOPE_IP, null)['name']],
            $ttlHours
        );
    }

    /**
     * Dry run of an automatic rule block (bot name, user agent, path).
     *
     * Same checks as blockRule(), where a rule needing a human confirmation is refused, recorded as
     * "dry_run".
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
    public function simulateRule(
        string $kind,
        string $value,
        int $ttlHours,
        ?int $alertId,
        string $reason,
        string $actor
    ): array {
        $backend = $this->getBackend();
        $ruleTarget = $this->assertRulesSupported($backend);
        $rule = $this->safeguards->normalizeRule($kind, $value);
        $warning = $this->safeguards->getRuleWarning($rule);
        if ($warning !== null) {
            throw new BlockConfirmationRequiredException(__('%1 Confirm to block it anyway.', $warning));
        }
        $data = $this->baseData(
            $ruleTarget,
            $rule['key'],
            $ttlHours,
            $alertId,
            $reason,
            $actor,
            MitigationStorage::ORIGIN_AUTO
        );
        return $this->recordDryRun(
            $data + ['acl_name' => $backend->getContainer(BlockBackendInterface::SCOPE_RULES, null)['name']],
            $ttlHours
        );
    }

    /**
     * Records a dry-run block, reusing a recent one for the same value.
     *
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
        $this->audit(
            'block.simulated',
            sprintf('%s would have been blocked until %s UTC (dry run)', $data['value'], $data['expires_at']),
            $block,
            $data['actor']
        );
        return $block;
    }

    /**
     * Blocks a user agent, bot name, TLS fingerprint or path in the backend's rules list.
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
        $backend = $this->getBackend();
        $ruleTarget = $this->assertRulesSupported($backend);
        $rule = $this->safeguards->normalizeRule($kind, $value);
        $warning = $this->safeguards->getRuleWarning($rule);
        if ($warning !== null && !$confirmed) {
            throw new BlockConfirmationRequiredException(__('%1 Confirm to block it anyway.', $warning));
        }
        $data = $this->baseData($ruleTarget, $rule['key'], $ttlHours, $alertId, $reason, $actor, $origin);
        if (($existing = $this->storage->findActive($data['target'], $data['value'])) !== null) {
            return $this->extend($existing, $data['expires_at'], $actor);
        }
        $check = $backend->check(false);
        if (!$check['rules_ok']) {
            throw new LocalizedException(__(
                '%1 is not ready to block rules: %2',
                $backend->getLabel(),
                $this->describeFailures($check, 'rules')
            ));
        }
        $container = $backend->getContainer(BlockBackendInterface::SCOPE_RULES, $check);
        $data += ['acl_name' => $container['name'], 'acl_id' => $container['id']];
        $note = $warning !== null ? ' (confirmed despite the warning)' : '';
        return $this->reserveAndWrite(
            $backend,
            $data,
            $note,
            static function (int $mitigationId, string $mark) use ($backend, $data): string {
                return $backend->addRule((string)$data['acl_id'], $data['value'], $mark);
            }
        );
    }

    /**
     * Removes an active block from its backend and records it as revoked.
     *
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
        $backend = $this->getBlockBackend($block);
        try {
            $existed = $this->removeEntry($backend, $block);
        } catch (BlockBackendException $exception) {
            $this->storage->update($mitigationId, ['error_message' => $exception->getMessage()]);
            throw new LocalizedException(__(
                '%1 could not remove the block: %2',
                $backend->getLabel(),
                $exception->getMessage()
            ));
        }
        $this->storage->close($mitigationId, MitigationStorage::STATUS_REVOKED, [
            'revoked_at' => gmdate('Y-m-d H:i:s'),
            'revoked_by' => mb_substr($actor, 0, 128),
            'error_message' => $existed ? null : sprintf('It was already gone from %s.', $backend->getLabel()),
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
                $this->removeEntry($this->getBlockBackend($block), $block);
            } catch (LocalizedException $exception) {
                $this->storage->update((int)$block['mitigation_id'], ['error_message' => $exception->getMessage()]);
                $this->logger->error(sprintf(
                    'Could not expire block #%d (%s): %s',
                    $block['mitigation_id'],
                    $block['value'],
                    $exception->getMessage()
                ));
                continue;
            }
            $this->storage->close(
                (int)$block['mitigation_id'],
                MitigationStorage::STATUS_EXPIRED,
                ['error_message' => null]
            );
            $this->audit(
                'block.expired',
                sprintf('%s unblocked: the block expired', $block['value']),
                $block,
                AuditLogger::ACTOR_CRON
            );
            $expired++;
        }
        return $expired;
    }

    /**
     * Compares the module's active blocks with what it owns in each backend (entries marked
     * "aisentinel:<id>"), for the configured backend and any other one that still has active blocks:
     *  - an active block whose entry is gone (removed by hand in the backend) is closed as revoked;
     *  - an entry of the module whose block already ended (a failed removal) is removed;
     *  - an entry with the module's mark but no known block is only reported, never touched.
     *
     * @return array{checked: int, closed: int, removed: int, unknown: int}
     * @throws LocalizedException
     */
    public function reconcile(): array
    {
        $summary = ['checked' => 0, 'closed' => 0, 'removed' => 0, 'unknown' => 0];
        if (!$this->config->isBlockEnabled()) {
            return $summary;
        }
        foreach ($this->getBackendsToReconcile() as $backend) {
            foreach ($backend->listEntries() as $list) {
                $owned = $this->ownedMarks((array)$list['entries']);
                $summary = $this->sum(
                    $summary,
                    $this->reconcileTarget($backend, (string)$list['target'], (string)$list['container_id'], $owned)
                );
            }
        }
        return $summary;
    }

    /**
     * Returns the backends to reconcile: the configured one and those with active blocks.
     *
     * @return BlockBackendInterface[] The configured backend and those with active blocks, if configured.
     * @throws LocalizedException
     */
    private function getBackendsToReconcile(): array
    {
        $backends = [];
        foreach ($this->backendPool->getAll() as $code => $backend) {
            $hasBlocks = $this->storage->findAllActive($backend->getIpTarget()) !== []
                || ($backend->getRuleTarget() !== null
                    && $this->storage->findAllActive($backend->getRuleTarget()) !== []);
            if ($backend->isConfigured() && ($hasBlocks || $code === $this->getBackend()->getCode())) {
                $backends[] = $backend;
            }
        }
        return $backends;
    }

    /**
     * Reconciles the active blocks of a target with the module's entries in its backend list.
     *
     * @param BlockBackendInterface $backend
     * @param string $target
     * @param string $containerId List id in the backend.
     * @param array $owned Entry id by block id.
     * @return array{checked: int, closed: int, removed: int, unknown: int}
     * @throws BlockBackendException
     */
    private function reconcileTarget(
        BlockBackendInterface $backend,
        string $target,
        string $containerId,
        array $owned
    ): array {
        $summary = ['checked' => count($owned), 'closed' => 0, 'removed' => 0, 'unknown' => 0];
        foreach ($this->storage->findAllActive($target) as $block) {
            if (!isset($owned[(int)$block['mitigation_id']]) && $block['acl_id'] === $containerId) {
                $this->storage->close((int)$block['mitigation_id'], MitigationStorage::STATUS_REVOKED, [
                    'revoked_at' => gmdate('Y-m-d H:i:s'),
                    'revoked_by' => sprintf('%s (removed outside AI Sentinel)', $backend->getCode()),
                ]);
                $this->audit(
                    'block.reconciled',
                    sprintf('%s: it was removed from %s outside AI Sentinel', $block['value'], $backend->getLabel()),
                    $block,
                    AuditLogger::ACTOR_CRON
                );
                $summary['closed']++;
            }
        }
        $blocks = $this->storage->loadMany(array_keys($owned));
        foreach ($owned as $mitigationId => $entryId) {
            $block = $blocks[$mitigationId] ?? null;
            if ($block === null) {
                $this->logger->warning(sprintf(
                    '%s %s entry "%s" is marked as block #%d, which does not exist; left untouched.',
                    $backend->getLabel(),
                    $target,
                    $entryId,
                    $mitigationId
                ));
                $summary['unknown']++;
            } elseif ($block['status'] !== MitigationStorage::STATUS_ACTIVE) {
                $backend->remove($target, $containerId, (string)$entryId);
                $this->audit(
                    'block.reconciled',
                    sprintf(
                        '%s: leftover %s entry removed (block %s)',
                        $block['value'],
                        $backend->getLabel(),
                        $block['status']
                    ),
                    $block,
                    AuditLogger::ACTOR_CRON
                );
                $summary['removed']++;
            }
        }
        return $summary;
    }

    /**
     * Reserves the block locally, writes it to the backend and marks it active.
     *
     * @param BlockBackendInterface $backend
     * @param array $data Block row data, with target, value, acl_id...
     * @param string $note Extra text for the audit.
     * @param callable $write fn(int $mitigationId, string $mark): string Writes to the backend, returns the entry id.
     * @return array
     * @throws LocalizedException
     */
    private function reserveAndWrite(BlockBackendInterface $backend, array $data, string $note, callable $write): array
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
        $mark = sprintf(
            '%s%d alert #%s %s',
            self::COMMENT_PREFIX,
            $mitigationId,
            $data['alert_id'] ?? '-',
            gmdate('Y-m-d')
        );
        try {
            $entryId = $write($mitigationId, $mark);
        } catch (BlockBackendException $exception) {
            $this->storage->close(
                $mitigationId,
                MitigationStorage::STATUS_FAILED,
                ['error_message' => $exception->getMessage()]
            );
            $this->audit(
                'block.failed',
                sprintf('Block of %s failed: %s', $data['value'], $exception->getMessage()),
                $data + ['mitigation_id' => $mitigationId],
                $data['actor']
            );
            throw new LocalizedException(__(
                '%1 could not apply the block: %2',
                $backend->getLabel(),
                $exception->getMessage()
            ));
        }
        $this->storage->update($mitigationId, ['status' => MitigationStorage::STATUS_ACTIVE, 'entry_id' => $entryId]);
        $block = (array)$this->storage->load($mitigationId);
        $this->audit(
            'block.applied',
            sprintf(
                '%s blocked in %s until %s UTC by %s%s',
                $data['value'],
                $backend->getLabel(),
                $data['expires_at'],
                $data['actor'],
                $note
            ),
            $block,
            $data['actor']
        );
        return $block;
    }

    /**
     * Builds the common data of a block row, with its expiry date from the clamped TTL.
     *
     * @param string $target
     * @param string $value
     * @param int $ttlHours
     * @param int|null $alertId
     * @param string $reason
     * @param string $actor
     * @param string $origin
     * @return array
     */
    private function baseData(
        string $target,
        string $value,
        int $ttlHours,
        ?int $alertId,
        string $reason,
        string $actor,
        string $origin
    ): array {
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
     * Ensures blocking is enabled in the configuration.
     *
     * @return void
     * @throws LocalizedException
     */
    private function assertEnabled(): void
    {
        if (!$this->config->isBlockEnabled()) {
            throw new LocalizedException(__('Blocking is disabled in the configuration.'));
        }
    }

    /**
     * Ensures the backend can block rules and returns their target.
     *
     * @param BlockBackendInterface $backend
     * @return string Target of the backend's rule blocks.
     * @throws LocalizedException When it only blocks addresses.
     */
    private function assertRulesSupported(BlockBackendInterface $backend): string
    {
        $target = $backend->getRuleTarget();
        if ($target === null) {
            throw new LocalizedException(
                __('%1 can only block addresses, not user agents, fingerprints or paths.', $backend->getLabel())
            );
        }
        return $target;
    }

    /**
     * Returns the backend that owns the target of the block.
     *
     * @param array $block
     * @return BlockBackendInterface The backend that wrote the block (maybe not the configured one anymore).
     * @throws LocalizedException
     */
    private function getBlockBackend(array $block): BlockBackendInterface
    {
        $backend = $this->backendPool->getByTarget((string)$block['target']);
        if ($backend === null) {
            throw new LocalizedException(__(
                'No block backend handles the target "%1" of block #%2.',
                $block['target'],
                $block['mitigation_id']
            ));
        }
        return $backend;
    }

    /**
     * Runs the address safeguards, requiring confirmation for ranges and recent buyers.
     *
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
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    '%1 is a whole network: every host in it is blocked and recent orders cannot be checked for a range. Confirm to block it anyway.',
                    $target['cidr']
                ));
            }
            return 0;
        }
        $orders = $this->safeguards->countRecentOrders($ip);
        if ($orders > 0 && !$confirmed) {
            throw new BlockConfirmationRequiredException(__(
                // phpcs:ignore Generic.Files.LineLength.TooLong
                '%1 placed %2 order(s) in the last %3 days: it may be a customer (or a shared office network). Confirm to block it anyway.',
                $ip,
                $orders,
                $this->config->getRecentOrdersDays()
            ));
        }
        return $orders;
    }

    /**
     * Extends an active block when the new expiry date is later, and returns the block.
     *
     * @param array $block
     * @param string $expiresAt
     * @param string $actor
     * @return array
     */
    private function extend(array $block, string $expiresAt, string $actor): array
    {
        if ($block['status'] === MitigationStorage::STATUS_ACTIVE && $expiresAt > $block['expires_at']) {
            $this->storage->update((int)$block['mitigation_id'], ['expires_at' => $expiresAt]);
            $this->audit(
                'block.extended',
                sprintf('%s: block extended until %s UTC by %s', $block['value'], $expiresAt, $actor),
                $block,
                $actor
            );
        }
        return (array)$this->storage->load((int)$block['mitigation_id']);
    }

    /**
     * Removes the entry of a block from its backend.
     *
     * @param BlockBackendInterface $backend
     * @param array $block
     * @return bool False if it was already gone from the backend.
     * @throws BlockBackendException
     */
    private function removeEntry(BlockBackendInterface $backend, array $block): bool
    {
        if (empty($block['acl_id']) || empty($block['entry_id'])) {
            return false;
        }
        return $backend->remove((string)$block['target'], (string)$block['acl_id'], (string)$block['entry_id']);
    }

    /**
     * Maps the backend entries carrying the module's mark to their block ids.
     *
     * @param array[] $entries Backend entries: {id, mark}.
     * @return array Entry id by block id, for the entries written by this module.
     */
    private function ownedMarks(array $entries): array
    {
        $owned = [];
        foreach ($entries as $entry) {
            if (preg_match(
                '/^' . preg_quote(self::COMMENT_PREFIX, '/') . '(\d+)\b/',
                (string)($entry['mark'] ?? ''),
                $matches
            )) {
                $owned[(int)$matches[1]] = (string)($entry['id'] ?? '');
            }
        }
        return $owned;
    }

    /**
     * Adds the counters of a reconciliation summary to another one.
     *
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
     * Limits a TTL in hours to between one hour and the configured maximum.
     *
     * @param int $ttlHours
     * @return int
     */
    private function clampTtl(int $ttlHours): int
    {
        return min(max(1, $ttlHours), $this->config->getBlockMaxTtlDays() * 24);
    }

    /**
     * Joins the details of the failed backend checks that apply to the scope.
     *
     * @param array $preflight
     * @param string $scope "ip" or "rules".
     * @return string
     */
    private function describeFailures(array $preflight, string $scope): string
    {
        $failed = array_filter(
            $preflight['checks'],
            static fn(array $check): bool => !$check['ok']
                && in_array($check['scope'] ?? 'common', ['common', $scope], true)
        );
        return implode(' ', array_map(static fn(array $check): string => $check['detail'], $failed));
    }

    /**
     * Writes an audit log entry about a block.
     *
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
            [
                'alert_id' => $block['alert_id'] ?? null,
                'value' => $block['value'] ?? null,
                'expires_at' => $block['expires_at'] ?? null,
            ],
            mb_substr($actor, 0, 128)
        );
    }
}

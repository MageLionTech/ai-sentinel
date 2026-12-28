<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Allowlist;

use MageLion\AiSentinel\Api\AllowlistBackendInterface;
use MageLion\AiSentinel\Api\BlockBackendInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Audit\AuditLogger;
use MageLion\AiSentinel\Model\Mitigation\Backend\BlockBackendPool;
use MageLion\AiSentinel\Model\Mitigation\BlockManager;
use MageLion\AiSentinel\Model\Network\CidrMatcher;
use MageLion\AiSentinel\Model\Storage\AllowlistStorage;
use MageLion\AiSentinel\Model\Storage\MitigationStorage;
use Magento\Framework\Exception\LocalizedException;
use Psr\Log\LoggerInterface;

/**
 * Managed allowlist: addresses and ranges (ERP, offices, payment gateways, monitoring) that are never blocked.
 *
 * The module's table is the source of truth. Adding an entry:
 *  - makes the module refuse any block (manual or automatic) that touches it (BlockSafeguards);
 *  - removes the active blocks that overlap it;
 *  - publishes it to the allowlist of the configured block backend, when it has one (Fastly allowlist ACL,
 *    nginx geo file, Cloudflare IP list), so the edge never blocks it either, whoever added the block.
 * Entries written to a backend carry the mark "aisentinel-allow:<id>"; only those are ever changed. The cron
 * expires entries and keeps the backend in line with the table (adds what is missing, removes leftovers).
 */
class AllowlistManager
{
    public const MARK_PREFIX = 'aisentinel-allow:';

    private const MIN_PREFIX_IPV4 = 16;
    private const MIN_PREFIX_IPV6 = 32;
    private const EXPIRE_BATCH = 100;

    /**
     * @var array|null Allowlist check of the configured backend, once per run.
     */
    private ?array $check = null;

    /**
     * @param Config $config
     * @param AllowlistStorage $storage
     * @param MitigationStorage $mitigationStorage
     * @param BlockBackendPool $backendPool
     * @param BlockManager $blockManager
     * @param CidrMatcher $cidrMatcher
     * @param AuditLogger $auditLogger
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly Config $config,
        private readonly AllowlistStorage $storage,
        private readonly MitigationStorage $mitigationStorage,
        private readonly BlockBackendPool $backendPool,
        private readonly BlockManager $blockManager,
        private readonly CidrMatcher $cidrMatcher,
        private readonly AuditLogger $auditLogger,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Validates an IP or range and returns its canonical network form.
     *
     * @param string $address IP or CIDR.
     * @return string Canonical "network/prefix".
     * @throws LocalizedException When it is not valid or too wide.
     */
    public function normalize(string $address): string
    {
        $cidr = $this->cidrMatcher->normalizeCidr(trim($address));
        if ($cidr === null) {
            throw new LocalizedException(__('"%1" is not a valid IP address or CIDR range.', $address));
        }
        [$ip, $prefix] = explode('/', $cidr) + [1 => ''];
        $ipv6 = str_contains($ip, ':');
        $prefix = $prefix === '' ? ($ipv6 ? 128 : 32) : (int)$prefix;
        $minimum = $ipv6 ? self::MIN_PREFIX_IPV6 : self::MIN_PREFIX_IPV4;
        if ($prefix < $minimum) {
            throw new LocalizedException(__(
                '%1 is too wide: the allowlist accepts ranges up to /%2 (IPv4) and /%3 (IPv6).',
                $address,
                self::MIN_PREFIX_IPV4,
                self::MIN_PREFIX_IPV6
            ));
        }
        $packed = (string)inet_pton($ip);
        $bits = strlen($packed) * 8;
        $mask = '';
        for ($byte = 0; $byte < $bits / 8; $byte++) {
            $keep = max(0, min(8, $prefix - $byte * 8));
            $mask .= pack('C', $keep === 0 ? 0 : (0xFF << (8 - $keep)) & 0xFF);
        }
        return inet_ntop($packed & $mask) . '/' . $prefix;
    }

    /**
     * Adds an address or range to the allowlist (or updates it), unblocks it and publishes it.
     *
     * @param string $address IP or CIDR.
     * @param string $comment Why it is allowed (ERP, office...).
     * @param int|null $ttlDays Null or 0 = never expires.
     * @param int|null $alertId Alert it was added from.
     * @param string $actor "admin:<user>", "cli"...
     * @return array{entry: array, unblocked: string[], message: string} The entry, the blocks removed and
     *     the publishing result.
     * @throws LocalizedException
     */
    public function add(string $address, string $comment, ?int $ttlDays, ?int $alertId, string $actor): array
    {
        $cidr = $this->normalize($address);
        $data = [
            'comment' => mb_substr(trim($comment), 0, 255) ?: null,
            'expires_at' => $ttlDays ? gmdate('Y-m-d H:i:s', time() + $ttlDays * 86400) : null,
        ];
        $existing = $this->storage->findByCidr($cidr);
        if ($existing !== null) {
            $this->storage->update((int)$existing['allowlist_id'], $data);
            $allowlistId = (int)$existing['allowlist_id'];
            $this->audit(
                'allowlist.updated',
                sprintf('%s allowlist entry updated by %s', $cidr, $actor),
                $allowlistId,
                $actor
            );
        } else {
            $allowlistId = $this->storage->insert($data + [
                'cidr' => $cidr,
                'alert_id' => $alertId ?: null,
                'created_by' => mb_substr($actor, 0, 128),
            ]);
            $this->audit(
                'allowlist.added',
                sprintf(
                    '%s added to the allowlist by %s%s',
                    $cidr,
                    $actor,
                    $data['comment'] ? ': ' . $data['comment'] : ''
                ),
                $allowlistId,
                $actor
            );
        }
        $unblocked = $this->unblockOverlapping($cidr, $actor);
        $entry = (array)$this->storage->load($allowlistId);
        $message = $this->publish($entry);
        return ['entry' => (array)$this->storage->load($allowlistId), 'unblocked' => $unblocked, 'message' => $message];
    }

    /**
     * Removes an entry from the allowlist and from the backend.
     *
     * @param int $allowlistId
     * @param string $actor
     * @return array The removed entry.
     * @throws LocalizedException When the backend could not remove it (the entry is kept).
     */
    public function remove(int $allowlistId, string $actor): array
    {
        $entry = $this->storage->load($allowlistId);
        if ($entry === null) {
            throw new LocalizedException(__('Allowlist entry #%1 does not exist.', $allowlistId));
        }
        $this->unpublish($entry);
        $this->storage->delete($allowlistId);
        $this->audit(
            'allowlist.removed',
            sprintf('%s removed from the allowlist by %s', $entry['cidr'], $actor),
            $allowlistId,
            $actor
        );
        return $entry;
    }

    /**
     * Removes the expired entries. A failed removal from the backend is retried next time.
     *
     * @return int Entries removed.
     */
    public function expireDue(): int
    {
        $removed = 0;
        foreach ($this->storage->findExpired(self::EXPIRE_BATCH) as $entry) {
            try {
                $this->unpublish($entry);
            } catch (LocalizedException $exception) {
                $this->storage->update((int)$entry['allowlist_id'], ['sync_error' => $exception->getMessage()]);
                $this->logger->error(
                    sprintf('Could not expire allowlist entry %s: %s', $entry['cidr'], $exception->getMessage())
                );
                continue;
            }
            $this->storage->delete((int)$entry['allowlist_id']);
            $this->audit(
                'allowlist.expired',
                sprintf('%s removed from the allowlist: it expired', $entry['cidr']),
                (int)$entry['allowlist_id'],
                AuditLogger::ACTOR_CRON
            );
            $removed++;
        }
        return $removed;
    }

    /**
     * Brings the allowlist of the configured backend in line with the table.
     *
     * Publishes the missing or failed entries, removes the module's leftover entries, and removes entries left
     * in a previous backend.
     *
     * @return array{added: int, removed: int, failed: int, local: int}
     */
    public function sync(): array
    {
        $summary = ['added' => 0, 'removed' => 0, 'failed' => 0, 'local' => 0];
        $entries = $this->storage->findAllCurrent();
        foreach ($entries as $entry) {
            if (!empty($entry['entry_id']) && $entry['backend'] !== $this->getActiveCode()) {
                $this->tryUnpublish($entry);
            }
        }
        $backend = $this->getAllowlistBackend();
        $check = $backend === null ? null : $this->getCheck($backend);
        if ($backend === null || !$check['ok']) {
            foreach ($this->storage->findAllCurrent() as $entry) {
                $this->publish($entry);
                $status = $this->storage->load((int)$entry['allowlist_id'])['sync_status'] ?? '';
                $summary[$status === AllowlistStorage::SYNC_LOCAL ? 'local' : 'failed']++;
            }
            return $summary;
        }
        try {
            $remote = $backend->listAllowlistEntries((string)$check['id']);
        } catch (LocalizedException $exception) {
            $this->logger->error('Could not list the backend allowlist: ' . $exception->getMessage());
            return $summary;
        }
        $owned = $this->ownedEntries($remote);
        $current = $this->storage->findAllCurrent();
        foreach ($current as $id => $entry) {
            $remoteEntry = $owned[(int)$id] ?? null;
            if ($remoteEntry !== null && $this->sameCidr($remoteEntry['cidr'], $entry['cidr'])) {
                $this->markSynced($entry, $backend, (string)$check['id'], (string)$remoteEntry['id']);
                continue;
            }
            $before = $entry['sync_status'];
            $this->storage->update((int)$id, ['entry_id' => null]);
            $this->publish(['entry_id' => null] + $entry, $remote);
            $after = $this->storage->load((int)$id)['sync_status'] ?? '';
            if ($after === AllowlistStorage::SYNC_SYNCED
                && ($before !== AllowlistStorage::SYNC_SYNCED || $remoteEntry === null)
            ) {
                $summary['added']++;
            } elseif ($after === AllowlistStorage::SYNC_FAILED) {
                $summary['failed']++;
            }
        }
        foreach ($owned as $id => $remoteEntry) {
            if (!isset($current[$id]) || !$this->sameCidr($remoteEntry['cidr'], $current[$id]['cidr'])) {
                try {
                    $backend->removeAllowlistEntry((string)$check['id'], (string)$remoteEntry['id']);
                    $summary['removed']++;
                } catch (LocalizedException $exception) {
                    $this->logger->error(sprintf(
                        'Could not remove the leftover allowlist entry %s: %s',
                        $remoteEntry['cidr'],
                        $exception->getMessage()
                    ));
                }
            }
        }
        return $summary;
    }

    /**
     * Describes where the allowlist is published, for the admin and the doctor.
     *
     * @param bool $check Whether to check the backend (remote call) or only describe it.
     * @return array{backend: string, supported: bool, ok: bool|null, detail: string, legacy: string[]}
     */
    public function getStatus(bool $check = false): array
    {
        $legacy = $this->config->getBlockAllowlist();
        if (!$this->config->isBlockEnabled()) {
            return ['backend' => '-', 'supported' => false, 'ok' => null, 'legacy' => $legacy, 'detail' => (string)__(
                'Blocking is disabled: the allowlist is only used by the module (dry-run automatic blocking).'
            )];
        }
        try {
            $active = $this->backendPool->getActive();
        } catch (LocalizedException $exception) {
            return [
                'backend' => '-',
                'supported' => false,
                'ok' => false,
                'legacy' => $legacy,
                'detail' => $exception->getMessage(),
            ];
        }
        if (!$active instanceof AllowlistBackendInterface) {
            return [
                'backend' => $active->getLabel(),
                'supported' => false,
                'ok' => null,
                'legacy' => $legacy,
                'detail' => (string)__(
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    '%1 has no allowlist support: the module never blocks these addresses, but blocks added in %1 by hand or by other tools are not prevented.',
                    $active->getLabel()
                ),
            ];
        }
        if (!$check) {
            return [
                'backend' => $active->getLabel(),
                'supported' => true,
                'ok' => null,
                'legacy' => $legacy,
                'detail' => (string)__('Entries are also published to the %1 allowlist.', $active->getLabel()),
            ];
        }
        $result = $this->getCheck($active, true);
        return [
            'backend' => $active->getLabel(),
            'supported' => true,
            'ok' => (bool)$result['ok'],
            'legacy' => $legacy,
            'detail' => (string)$result['detail'],
        ];
    }

    /**
     * Publishes one entry to the configured backend and records the result in the entry.
     *
     * @param array $entry Allowlist row.
     * @param array[]|null $remote Entries already listed from the backend (null = list them).
     * @return string Human result, for the admin.
     */
    private function publish(array $entry, ?array $remote = null): string
    {
        $allowlistId = (int)$entry['allowlist_id'];
        $backend = $this->getAllowlistBackend();
        if ($backend === null) {
            $status = $this->getStatus();
            $this->storage->update($allowlistId, [
                'sync_status' => AllowlistStorage::SYNC_LOCAL,
                'sync_error' => null,
                'backend' => null,
                'container_id' => null,
                'entry_id' => null,
            ]);
            return $status['detail'];
        }
        if (!empty($entry['entry_id']) && $entry['backend'] !== $backend->getCode()) {
            $this->tryUnpublish($entry);
        }
        $check = $this->getCheck($backend);
        if (!$check['ok']) {
            return $this->markFailed($allowlistId, $backend, (string)$check['detail']);
        }
        $containerId = (string)$check['id'];
        try {
            $remote ??= $backend->listAllowlistEntries($containerId);
            foreach ($remote as $remoteEntry) {
                if (!$this->sameCidr((string)$remoteEntry['cidr'], (string)$entry['cidr'])) {
                    continue;
                }
                $owner = $this->ownerOf((string)$remoteEntry['mark']);
                if ($owner === $allowlistId) {
                    $this->markSynced($entry, $backend, $containerId, (string)$remoteEntry['id']);
                    return (string)__('%1 is in the %2 allowlist.', $entry['cidr'], $backend->getLabel());
                }
                if ($owner === null) {
                    // Added by hand: it is already allowed; the module does not take it over.
                    $this->markSynced($entry, $backend, $containerId, null);
                    return (string)__(
                        '%1 was already in the %2 allowlist (added by hand).',
                        $entry['cidr'],
                        $backend->getLabel()
                    );
                }
            }
            $mark = sprintf('%s%d %s', self::MARK_PREFIX, $allowlistId, gmdate('Y-m-d'));
            $entryId = $backend->addAllowlistEntry($containerId, (string)$entry['cidr'], $mark);
        } catch (LocalizedException $exception) {
            return $this->markFailed($allowlistId, $backend, $exception->getMessage());
        }
        $this->markSynced($entry, $backend, $containerId, $entryId);
        return (string)__('%1 added to the %2 allowlist.', $entry['cidr'], $backend->getLabel());
    }

    /**
     * Removes the entry of the module from the backend it was published to.
     *
     * @param array $entry
     * @return void
     * @throws LocalizedException
     */
    private function unpublish(array $entry): void
    {
        if (empty($entry['entry_id']) || empty($entry['backend']) || empty($entry['container_id'])) {
            return;
        }
        try {
            $backend = $this->backendPool->get((string)$entry['backend']);
        } catch (LocalizedException) {
            return;
        }
        if ($backend instanceof AllowlistBackendInterface) {
            $backend->removeAllowlistEntry((string)$entry['container_id'], (string)$entry['entry_id']);
        }
    }

    /**
     * Removes the entry from its previous backend, logging failures.
     *
     * @param array $entry
     * @return void
     */
    private function tryUnpublish(array $entry): void
    {
        try {
            $this->unpublish($entry);
            $this->storage->update(
                (int)$entry['allowlist_id'],
                ['entry_id' => null, 'backend' => null, 'container_id' => null]
            );
        } catch (LocalizedException $exception) {
            $this->logger->warning(sprintf(
                'Could not remove allowlist entry %s from %s: %s',
                $entry['cidr'],
                $entry['backend'],
                $exception->getMessage()
            ));
        }
    }

    /**
     * Removes the active blocks that overlap an allowlisted range.
     *
     * @param string $cidr
     * @param string $actor
     * @return string[] Values unblocked.
     */
    private function unblockOverlapping(string $cidr, string $actor): array
    {
        $unblocked = [];
        foreach ($this->backendPool->getAll() as $backend) {
            foreach ($this->mitigationStorage->findAllActive($backend->getIpTarget()) as $block) {
                if (!$this->cidrMatcher->overlaps($cidr, (string)$block['value'])) {
                    continue;
                }
                try {
                    $this->blockManager->unblock((int)$block['mitigation_id'], $actor . ' (allowlisted)');
                    $unblocked[] = (string)$block['value'];
                } catch (LocalizedException $exception) {
                    $this->logger->error(sprintf(
                        'Could not unblock %s after allowlisting %s: %s',
                        $block['value'],
                        $cidr,
                        $exception->getMessage()
                    ));
                }
            }
        }
        return $unblocked;
    }

    /**
     * Returns the configured backend when blocking is enabled and it supports an allowlist.
     *
     * @return (BlockBackendInterface&AllowlistBackendInterface)|null
     */
    private function getAllowlistBackend(): ?AllowlistBackendInterface
    {
        if (!$this->config->isBlockEnabled()) {
            return null;
        }
        try {
            $backend = $this->backendPool->getActive();
        } catch (LocalizedException) {
            return null;
        }
        return $backend instanceof AllowlistBackendInterface ? $backend : null;
    }

    /**
     * Returns the code of the configured backend.
     *
     * @return string|null
     */
    private function getActiveCode(): ?string
    {
        $backend = $this->getAllowlistBackend();
        return $backend instanceof BlockBackendInterface ? $backend->getCode() : null;
    }

    /**
     * Returns the allowlist check of the backend, once per run.
     *
     * @param AllowlistBackendInterface $backend
     * @param bool $fresh
     * @return array
     */
    private function getCheck(AllowlistBackendInterface $backend, bool $fresh = false): array
    {
        if ($this->check === null || $fresh) {
            try {
                $this->check = $backend->checkAllowlist();
            } catch (LocalizedException $exception) {
                $this->check = ['ok' => false, 'name' => '-', 'id' => null, 'detail' => $exception->getMessage()];
            }
        }
        return $this->check;
    }

    /**
     * Records a successful publication.
     *
     * @param array $entry
     * @param AllowlistBackendInterface $backend
     * @param string $containerId
     * @param string|null $entryId Null when the address was already there, added by hand.
     * @return void
     */
    private function markSynced(
        array $entry,
        AllowlistBackendInterface $backend,
        string $containerId,
        ?string $entryId
    ): void {
        $this->storage->update((int)$entry['allowlist_id'], [
            'sync_status' => AllowlistStorage::SYNC_SYNCED,
            'sync_error' => null,
            'backend' => $backend instanceof BlockBackendInterface ? $backend->getCode() : null,
            'container_id' => $containerId,
            'entry_id' => $entryId,
            'synced_at' => gmdate('Y-m-d H:i:s'),
        ]);
    }

    /**
     * Records a failed publication.
     *
     * @param int $allowlistId
     * @param AllowlistBackendInterface $backend
     * @param string $error
     * @return string Human result.
     */
    private function markFailed(int $allowlistId, AllowlistBackendInterface $backend, string $error): string
    {
        $label = $backend instanceof BlockBackendInterface ? $backend->getLabel() : '-';
        $this->storage->update($allowlistId, [
            'sync_status' => AllowlistStorage::SYNC_FAILED,
            'sync_error' => mb_substr($error, 0, 2000),
        ]);
        return (string)__(
            'Saved in the module, but it could not be published to the %1 allowlist (retried by the cron): %2',
            $label,
            $error
        );
    }

    /**
     * Maps the backend entries carrying the module's mark to their allowlist ids.
     *
     * @param array[] $remote
     * @return array Remote entry by allowlist id.
     */
    private function ownedEntries(array $remote): array
    {
        $owned = [];
        foreach ($remote as $remoteEntry) {
            $id = $this->ownerOf((string)($remoteEntry['mark'] ?? ''));
            if ($id !== null) {
                $owned[$id] = $remoteEntry;
            }
        }
        return $owned;
    }

    /**
     * Returns the allowlist id in a mark, null when it is not the module's.
     *
     * @param string $mark
     * @return int|null
     */
    private function ownerOf(string $mark): ?int
    {
        return preg_match('/^' . preg_quote(self::MARK_PREFIX, '/') . '(\d+)\b/', $mark, $matches)
            ? (int)$matches[1]
            : null;
    }

    /**
     * Tells whether two IP/CIDR notations are the same network.
     *
     * @param string $first
     * @param string $second
     * @return bool
     */
    private function sameCidr(string $first, string $second): bool
    {
        try {
            return $this->normalize($first) === $this->normalize($second);
        } catch (LocalizedException) {
            return false;
        }
    }

    /**
     * Writes an audit log entry about the allowlist.
     *
     * @param string $action
     * @param string $message
     * @param int $allowlistId
     * @param string $actor
     * @return void
     */
    private function audit(string $action, string $message, int $allowlistId, string $actor): void
    {
        $this->auditLogger->log(
            $action,
            $message,
            AuditLogger::ENTITY_ALLOWLIST,
            $allowlistId,
            [],
            mb_substr($actor, 0, 128)
        );
    }
}

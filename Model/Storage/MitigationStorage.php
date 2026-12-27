<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Storage;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Adapter\DuplicateException;

/**
 * Persistence of edge blocks. A block reserves its address with active_key (unique) before anything
 * is written to the block backend, and releases it when it ends.
 */
class MitigationStorage
{
    public const TABLE = 'magelion_aisentinel_mitigation';

    public const STATUS_PENDING = 'pending';
    public const STATUS_ACTIVE = 'active';
    public const STATUS_EXPIRED = 'expired';
    public const STATUS_REVOKED = 'revoked';
    public const STATUS_FAILED = 'failed';
    public const STATUS_DRY_RUN = 'dry_run';

    public const ORIGIN_MANUAL = 'manual';
    public const ORIGIN_AUTO = 'auto';

    public const TARGET_FASTLY_ACL = 'fastly_acl';
    public const TARGET_FASTLY_DICT = 'fastly_dict';

    /**
     * @param ResourceConnection $resourceConnection
     */
    public function __construct(private readonly ResourceConnection $resourceConnection)
    {
    }

    /**
     * Inserts a pending block, reserving its value against concurrent blocks.
     *
     * @param array $data Must include target and value.
     * @return int|null New id, or null if the address already has a pending or active block.
     */
    public function reserve(array $data): ?int
    {
        /** @var \Magento\Framework\DB\Adapter\Pdo\Mysql $connection */
        $connection = $this->getConnection();
        $now = gmdate('Y-m-d H:i:s');
        try {
            $connection->insert($this->getTable(), $data + [
                'active_key' => $this->activeKey($data['target'], $data['value']),
                'status' => self::STATUS_PENDING,
                'created_at' => $now,
                'updated_at' => $now,
            ]);
        } catch (DuplicateException) {
            return null;
        }
        return (int)$connection->lastInsertId($this->getTable());
    }

    /**
     * Updates a block record.
     *
     * @param int $mitigationId
     * @param array $data
     * @return void
     */
    public function update(int $mitigationId, array $data): void
    {
        $this->getConnection()->update(
            $this->getTable(),
            $data + ['updated_at' => gmdate('Y-m-d H:i:s')],
            ['mitigation_id = ?' => $mitigationId]
        );
    }

    /**
     * Ends a block: releases the address so it can be blocked again.
     *
     * @param int $mitigationId
     * @param string $status
     * @param array $data
     * @return void
     */
    public function close(int $mitigationId, string $status, array $data = []): void
    {
        $this->update($mitigationId, ['status' => $status, 'active_key' => null] + $data);
    }

    /**
     * Loads a block record by id.
     *
     * @param int $mitigationId
     * @return array|null
     */
    public function load(int $mitigationId): ?array
    {
        $connection = $this->getConnection();
        return $connection->fetchRow(
            $connection->select()->from($this->getTable())->where('mitigation_id = ?', $mitigationId)
        ) ?: null;
    }

    /**
     * Returns the pending or active block of a value.
     *
     * @param string $target
     * @param string $value
     * @return array|null The pending or active block of the address.
     */
    public function findActive(string $target, string $value): ?array
    {
        $connection = $this->getConnection();
        return $connection->fetchRow(
            $connection->select()->from($this->getTable())->where('active_key = ?', $this->activeKey($target, $value))
        ) ?: null;
    }

    /**
     * Counts the previous blocks of a value.
     *
     * @param string $target
     * @param string $value
     * @return int Blocks this address had before (any status except failed).
     */
    public function countPrevious(string $target, string $value): int
    {
        $connection = $this->getConnection();
        return (int)$connection->fetchOne(
            $connection->select()
                ->from($this->getTable(), ['COUNT(*)'])
                ->where('target = ?', $target)
                ->where('value = ?', $value)
                ->where('status IN (?)', [self::STATUS_ACTIVE, self::STATUS_EXPIRED, self::STATUS_REVOKED])
        );
    }

    /**
     * Inserts a record that never reserves its value (dry-run decisions).
     *
     * @param array $data
     * @return int
     */
    public function insertRecord(array $data): int
    {
        /** @var \Magento\Framework\DB\Adapter\Pdo\Mysql $connection */
        $connection = $this->getConnection();
        $now = gmdate('Y-m-d H:i:s');
        $connection->insert($this->getTable(), $data + ['created_at' => $now, 'updated_at' => $now]);
        return (int)$connection->lastInsertId($this->getTable());
    }

    /**
     * Counts the automatic blocks created in the last seconds with the given statuses.
     *
     * @param string[] $statuses
     * @param int $seconds
     * @return int Automatic blocks (or simulations) created in the last $seconds with those statuses.
     */
    public function countAutomaticSince(array $statuses, int $seconds): int
    {
        $connection = $this->getConnection();
        return (int)$connection->fetchOne(
            $connection->select()
                ->from($this->getTable(), ['COUNT(*)'])
                ->where('origin = ?', self::ORIGIN_AUTO)
                ->where('status IN (?)', $statuses)
                ->where('created_at >= ?', gmdate('Y-m-d H:i:s', time() - $seconds))
        );
    }

    /**
     * Returns a recent dry-run decision for a value.
     *
     * @param string $target
     * @param string $value
     * @param int $seconds
     * @return array|null A dry-run decision for this value in the last $seconds.
     */
    public function findRecentDryRun(string $target, string $value, int $seconds): ?array
    {
        $connection = $this->getConnection();
        return $connection->fetchRow(
            $connection->select()
                ->from($this->getTable())
                ->where('target = ?', $target)
                ->where('value = ?', $value)
                ->where('status = ?', self::STATUS_DRY_RUN)
                ->where('created_at >= ?', gmdate('Y-m-d H:i:s', time() - $seconds))
                ->order('mitigation_id DESC')
                ->limit(1)
        ) ?: null;
    }

    /**
     * Returns the active blocks whose time is up.
     *
     * @param int $limit
     * @return array[] Active blocks whose time is up.
     */
    public function findExpired(int $limit): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()
                ->from($this->getTable())
                ->where('status = ?', self::STATUS_ACTIVE)
                ->where('expires_at <= ?', gmdate('Y-m-d H:i:s'))
                ->order('expires_at ASC')
                ->limit($limit)
        );
    }

    /**
     * Returns the active blocks of a target.
     *
     * @param string $target
     * @return array[] Active blocks of a target.
     */
    public function findAllActive(string $target): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()
                ->from($this->getTable())
                ->where('target = ?', $target)
                ->where('status = ?', self::STATUS_ACTIVE)
        );
    }

    /**
     * Loads block records by id.
     *
     * @param int[] $ids
     * @return array[] Rows by id.
     */
    public function loadMany(array $ids): array
    {
        if ($ids === []) {
            return [];
        }
        $connection = $this->getConnection();
        $rows = $connection->fetchAll(
            $connection->select()->from($this->getTable())->where('mitigation_id IN (?)', $ids)
        );
        return array_column($rows, null, 'mitigation_id');
    }

    /**
     * Returns the blocks of a value, most recent first.
     *
     * @param string $value
     * @return array[] Blocks of an address, most recent first.
     */
    public function findByValue(string $value): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()->from($this->getTable())->where('value = ?', $value)->order('mitigation_id DESC')
        );
    }

    /**
     * Builds the unique key that reserves a value while its block is pending or active.
     *
     * @param string $target
     * @param string $value
     * @return string
     */
    private function activeKey(string $target, string $value): string
    {
        return $target . '|' . $value;
    }

    /**
     * Returns the database connection.
     *
     * @return AdapterInterface
     */
    private function getConnection(): AdapterInterface
    {
        return $this->resourceConnection->getConnection();
    }

    /**
     * Returns the name of the mitigation table.
     *
     * @return string
     */
    private function getTable(): string
    {
        return $this->resourceConnection->getTableName(self::TABLE);
    }
}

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

/**
 * Persistence of the managed allowlist (addresses that are never blocked).
 */
class AllowlistStorage
{
    public const TABLE = 'magelion_aisentinel_allowlist';

    public const SYNC_PENDING = 'pending';
    public const SYNC_SYNCED = 'synced';
    public const SYNC_FAILED = 'failed';
    public const SYNC_LOCAL = 'local';

    /**
     * @param ResourceConnection $resourceConnection
     */
    public function __construct(private readonly ResourceConnection $resourceConnection)
    {
    }

    /**
     * Inserts an entry.
     *
     * @param array $data Must include cidr and created_by.
     * @return int New id.
     */
    public function insert(array $data): int
    {
        $connection = $this->getConnection();
        $now = gmdate('Y-m-d H:i:s');
        $connection->insert($this->getTable(), $data + [
            'sync_status' => self::SYNC_PENDING,
            'created_at' => $now,
            'updated_at' => $now,
        ]);
        return (int)$connection->lastInsertId($this->getTable());
    }

    /**
     * Updates an entry.
     *
     * @param int $allowlistId
     * @param array $data
     * @return void
     */
    public function update(int $allowlistId, array $data): void
    {
        $this->getConnection()->update(
            $this->getTable(),
            $data + ['updated_at' => gmdate('Y-m-d H:i:s')],
            ['allowlist_id = ?' => $allowlistId]
        );
    }

    /**
     * Deletes an entry.
     *
     * @param int $allowlistId
     * @return void
     */
    public function delete(int $allowlistId): void
    {
        $this->getConnection()->delete($this->getTable(), ['allowlist_id = ?' => $allowlistId]);
    }

    /**
     * Loads an entry by id.
     *
     * @param int $allowlistId
     * @return array|null
     */
    public function load(int $allowlistId): ?array
    {
        $connection = $this->getConnection();
        $row = $connection->fetchRow(
            $connection->select()->from($this->getTable())->where('allowlist_id = ?', $allowlistId)
        );
        return $row ?: null;
    }

    /**
     * Loads an entry by its canonical CIDR.
     *
     * @param string $cidr
     * @return array|null
     */
    public function findByCidr(string $cidr): ?array
    {
        $connection = $this->getConnection();
        $row = $connection->fetchRow($connection->select()->from($this->getTable())->where('cidr = ?', $cidr));
        return $row ?: null;
    }

    /**
     * Returns every entry that has not expired.
     *
     * @return array[] Rows by id.
     */
    public function findAllCurrent(): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAssoc(
            $connection->select()
                ->from($this->getTable())
                ->where('expires_at IS NULL OR expires_at > ?', gmdate('Y-m-d H:i:s'))
                ->order('allowlist_id ASC')
        );
    }

    /**
     * Returns the CIDRs of the entries that have not expired.
     *
     * @return string[]
     */
    public function getCurrentCidrs(): array
    {
        $connection = $this->getConnection();
        return array_map('strval', $connection->fetchCol(
            $connection->select()
                ->from($this->getTable(), ['cidr'])
                ->where('expires_at IS NULL OR expires_at > ?', gmdate('Y-m-d H:i:s'))
        ));
    }

    /**
     * Returns the expired entries.
     *
     * @param int $limit
     * @return array[]
     */
    public function findExpired(int $limit): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()
                ->from($this->getTable())
                ->where('expires_at IS NOT NULL AND expires_at <= ?', gmdate('Y-m-d H:i:s'))
                ->limit($limit)
        );
    }

    /**
     * Counts entries by sync status (current entries only).
     *
     * @return array<string, int>
     */
    public function countBySyncStatus(): array
    {
        $connection = $this->getConnection();
        return array_map('intval', $connection->fetchPairs(
            $connection->select()
                ->from($this->getTable(), ['sync_status', 'COUNT(*)'])
                ->where('expires_at IS NULL OR expires_at > ?', gmdate('Y-m-d H:i:s'))
                ->group('sync_status')
        ));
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
     * Returns the table name with prefix.
     *
     * @return string
     */
    private function getTable(): string
    {
        return $this->resourceConnection->getTableName(self::TABLE);
    }
}

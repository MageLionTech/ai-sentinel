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
 * Persistence of the path rules.
 */
class PathRuleStorage
{
    public const TABLE = 'magelion_aisentinel_path_rule';

    public const MATCH_EXACT = 'exact';
    public const MATCH_PREFIX = 'prefix';
    public const MATCH_REGEX = 'regex';

    /**
     * @param ResourceConnection $resourceConnection
     */
    public function __construct(private readonly ResourceConnection $resourceConnection)
    {
    }

    /**
     * Inserts or updates a rule.
     *
     * @param array $data Rule columns; with rule_id to update.
     * @return int Rule id.
     */
    public function save(array $data): int
    {
        $connection = $this->getConnection();
        $now = gmdate('Y-m-d H:i:s');
        $ruleId = (int)($data['rule_id'] ?? 0);
        unset($data['rule_id'], $data['created_at']);
        $data['updated_at'] = $now;
        if ($ruleId > 0) {
            $connection->update($this->getTable(), $data, ['rule_id = ?' => $ruleId]);
            return $ruleId;
        }
        $connection->insert($this->getTable(), $data + ['created_at' => $now]);
        return (int)$connection->lastInsertId($this->getTable());
    }

    /**
     * Deletes a rule.
     *
     * @param int $ruleId
     * @return void
     */
    public function delete(int $ruleId): void
    {
        $this->getConnection()->delete($this->getTable(), ['rule_id = ?' => $ruleId]);
    }

    /**
     * Loads a rule by id.
     *
     * @param int $ruleId
     * @return array|null
     */
    public function load(int $ruleId): ?array
    {
        $connection = $this->getConnection();
        $row = $connection->fetchRow($connection->select()->from($this->getTable())->where('rule_id = ?', $ruleId));
        return $row ?: null;
    }

    /**
     * Returns the active rules, in id order (the published order).
     *
     * @return array[]
     */
    public function findActive(): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()->from($this->getTable())->where('is_active = 1')->order('rule_id ASC')
        );
    }

    /**
     * Returns every rule.
     *
     * @return array[]
     */
    public function findAll(): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll($connection->select()->from($this->getTable())->order('rule_id ASC'));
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

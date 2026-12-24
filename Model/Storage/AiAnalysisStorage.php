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
 * Persistence of AI analysis attempts, and the usage figures the hourly budget is checked against.
 */
class AiAnalysisStorage
{
    public const TABLE = 'magelion_aisentinel_ai_analysis';

    public const STATUS_OK = 'ok';
    public const STATUS_INVALID = 'invalid';
    public const STATUS_ERROR = 'error';
    public const STATUS_SKIPPED_BUDGET = 'skipped_budget';

    /**
     * Statuses of attempts that actually called the provider (and count against the budget).
     */
    private const CALLED_STATUSES = [self::STATUS_OK, self::STATUS_INVALID, self::STATUS_ERROR];

    /**
     * @param ResourceConnection $resourceConnection
     */
    public function __construct(private readonly ResourceConnection $resourceConnection)
    {
    }

    /**
     * @param array $data
     * @return int
     */
    public function insert(array $data): int
    {
        /** @var \Magento\Framework\DB\Adapter\Pdo\Mysql $connection */
        $connection = $this->getConnection();
        $connection->insert($this->getTable(), $data + ['created_at' => gmdate('Y-m-d H:i:s')]);
        return (int)$connection->lastInsertId($this->getTable());
    }

    /**
     * @param int $alertId
     * @param bool|null $comparison Null for any attempt, false for official ones, true for comparisons.
     * @param string|null $status Only attempts with this status.
     * @return array|null Most recent matching attempt.
     */
    public function getLatest(int $alertId, ?bool $comparison = null, ?string $status = null): ?array
    {
        $connection = $this->getConnection();
        $select = $connection->select()
            ->from($this->getTable())
            ->where('alert_id = ?', $alertId)
            ->order('analysis_id DESC')
            ->limit(1);
        if ($comparison !== null) {
            $select->where('is_comparison = ?', (int)$comparison);
        }
        if ($status !== null) {
            $select->where('status = ?', $status);
        }
        return $connection->fetchRow($select) ?: null;
    }

    /**
     * @param int $alertId
     * @param int $limit
     * @return array[] Most recent first.
     */
    public function getRecent(int $alertId, int $limit): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()
                ->from($this->getTable())
                ->where('alert_id = ?', $alertId)
                ->order('analysis_id DESC')
                ->limit($limit)
        );
    }

    /**
     * @param int $seconds
     * @return array{calls: int, tokens: int} Provider calls and tokens used in the last $seconds.
     */
    public function getUsageSince(int $seconds): array
    {
        $connection = $this->getConnection();
        $row = $connection->fetchRow(
            $connection->select()
                ->from($this->getTable(), [
                    'calls' => 'COUNT(*)',
                    'tokens' => 'COALESCE(SUM(input_tokens + output_tokens), 0)',
                ])
                ->where('status IN (?)', self::CALLED_STATUSES)
                ->where('created_at >= ?', gmdate('Y-m-d H:i:s', time() - $seconds))
        ) ?: [];
        return ['calls' => (int)($row['calls'] ?? 0), 'tokens' => (int)($row['tokens'] ?? 0)];
    }

    /**
     * @return AdapterInterface
     */
    private function getConnection(): AdapterInterface
    {
        return $this->resourceConnection->getConnection();
    }

    /**
     * @return string
     */
    private function getTable(): string
    {
        return $this->resourceConnection->getTableName(self::TABLE);
    }
}

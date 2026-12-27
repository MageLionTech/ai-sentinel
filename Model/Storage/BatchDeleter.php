<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Storage;

use Magento\Framework\App\ResourceConnection;

/**
 * Retention deletes in bounded batches: one giant DELETE over months of rows would hold row locks on
 * tables the webhook is inserting into (and cascade into child tables) for the whole statement.
 */
class BatchDeleter
{
    private const BATCH_SIZE = 1000;
    private const MAX_BATCHES = 500;

    /**
     * @param ResourceConnection $resourceConnection
     */
    public function __construct(private readonly ResourceConnection $resourceConnection)
    {
    }

    /**
     * Deletes the rows older than the given number of days, in batches.
     *
     * @param string $table Resolved table name.
     * @param string $dateColumn
     * @param string $idColumn Primary key, to delete in a stable order.
     * @param int $days Rows whose $dateColumn is older than this many days are deleted.
     * @return int Deleted rows (in this run; a later run continues if MAX_BATCHES was reached).
     */
    public function deleteOlderThan(string $table, string $dateColumn, string $idColumn, int $days): int
    {
        $connection = $this->resourceConnection->getConnection();
        $threshold = gmdate('Y-m-d H:i:s', time() - $days * 86400);
        $deleted = 0;
        for ($batch = 0; $batch < self::MAX_BATCHES; $batch++) {
            $select = $connection->select()
                ->from($table, [$idColumn])
                ->where($dateColumn . ' < ?', $threshold)
                ->order($idColumn . ' ASC')
                ->limit(self::BATCH_SIZE);
            $ids = array_map('intval', $connection->fetchCol($select));
            if ($ids === []) {
                break;
            }
            $deleted += $connection->delete($table, [$idColumn . ' IN (?)' => $ids]);
            if (count($ids) < self::BATCH_SIZE) {
                break;
            }
        }
        return $deleted;
    }
}

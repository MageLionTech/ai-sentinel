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
 * Persistence of received events (raw deliveries). Plain SQL on purpose: the status transitions
 * must be atomic (a queue consumer and the rescue cron can race for the same event), which a
 * load-modify-save model would not guarantee.
 *
 * Every timestamp is written explicitly in UTC (gmdate) and compared against UTC thresholds.
 */
class EventStorage
{
    public const TABLE = 'magelion_aisentinel_event';

    public const STATUS_RECEIVED = 'received';
    public const STATUS_PROCESSING = 'processing';
    public const STATUS_PROCESSED = 'processed';
    public const STATUS_REJECTED = 'rejected';
    public const STATUS_FAILED = 'failed';

    private const MAX_ERROR_LENGTH = 2000;
    private const MAX_USER_AGENT_LENGTH = 255;

    /**
     * @param ResourceConnection $resourceConnection
     * @param BatchDeleter $batchDeleter
     */
    public function __construct(
        private readonly ResourceConnection $resourceConnection,
        private readonly BatchDeleter $batchDeleter
    ) {
    }

    /**
     * Stores a delivery, or counts it again if the same body was already received from the source.
     *
     * The body must be exactly the same and come from the same source (sources retry on timeouts, so
     * duplicates are expected and harmless).
     *
     * @param string $sourceCode
     * @param string $payload
     * @param string|null $remoteIp
     * @param string|null $userAgent
     * @return array{event_id: int, duplicate: bool}
     */
    public function store(string $sourceCode, string $payload, ?string $remoteIp, ?string $userAgent): array
    {
        $connection = $this->getConnection();
        $table = $this->getTable();
        $dedupeKey = hash('sha256', $sourceCode . "\n" . $payload);
        $now = gmdate('Y-m-d H:i:s');

        $existingId = $this->findIdByDedupeKey($dedupeKey);
        if ($existingId === null) {
            try {
                $connection->insert($table, [
                    'source_code' => $sourceCode,
                    'dedupe_key' => $dedupeKey,
                    'status' => self::STATUS_RECEIVED,
                    'remote_ip' => $remoteIp !== null ? substr($remoteIp, 0, 45) : null,
                    'user_agent' => $userAgent !== null ? mb_substr($userAgent, 0, self::MAX_USER_AGENT_LENGTH) : null,
                    'payload' => $payload,
                    'payload_size' => strlen($payload),
                    'received_at' => $now,
                    'last_received_at' => $now,
                ]);
                /** @var \Magento\Framework\DB\Adapter\Pdo\Mysql $connection */
                return ['event_id' => (int)$connection->lastInsertId($table), 'duplicate' => false];
            } catch (DuplicateException) {
                // Same body delivered twice concurrently: the other request won the insert.
                $existingId = $this->findIdByDedupeKey($dedupeKey);
            }
        }

        $connection->update(
            $table,
            ['delivery_count' => new \Zend_Db_Expr('LEAST(delivery_count + 1, 65535)'), 'last_received_at' => $now],
            ['event_id = ?' => $existingId]
        );
        return ['event_id' => (int)$existingId, 'duplicate' => true];
    }

    /**
     * Counts the events first received in the last given seconds.
     *
     * @param int $seconds
     * @param string|null $sourceCode Only that source's events, or every source.
     * @return int Events first received in the last $seconds (duplicates not counted again).
     */
    public function countReceivedSince(int $seconds, ?string $sourceCode = null): int
    {
        $connection = $this->getConnection();
        $select = $connection->select()
            ->from($this->getTable(), ['total' => new \Zend_Db_Expr('COUNT(*)')])
            ->where('received_at >= ?', gmdate('Y-m-d H:i:s', time() - $seconds));
        if ($sourceCode !== null) {
            $select->where('source_code = ?', $sourceCode);
        }
        return (int)$connection->fetchOne($select);
    }

    /**
     * Counts the events claimed for processing in the last given seconds.
     *
     * @param int $seconds
     * @return int Events being processed that were claimed in the last $seconds.
     */
    public function countProcessingSince(int $seconds): int
    {
        $connection = $this->getConnection();
        $select = $connection->select()
            ->from($this->getTable(), ['total' => new \Zend_Db_Expr('COUNT(*)')])
            ->where('status = ?', self::STATUS_PROCESSING)
            ->where('locked_at >= ?', gmdate('Y-m-d H:i:s', time() - $seconds));
        return (int)$connection->fetchOne($select);
    }

    /**
     * Atomically moves a "received" event to "processing". Only the caller that gets true may process it.
     *
     * @param int $eventId
     * @return bool
     */
    public function claim(int $eventId): bool
    {
        $affected = $this->getConnection()->update(
            $this->getTable(),
            [
                'status' => self::STATUS_PROCESSING,
                'attempts' => new \Zend_Db_Expr('attempts + 1'),
                'locked_at' => gmdate('Y-m-d H:i:s'),
            ],
            ['event_id = ?' => $eventId, 'status = ?' => self::STATUS_RECEIVED]
        );
        return $affected === 1;
    }

    /**
     * Loads an event row by id.
     *
     * @param int $eventId
     * @return array|null
     */
    public function load(int $eventId): ?array
    {
        $connection = $this->getConnection();
        $row = $connection->fetchRow(
            $connection->select()->from($this->getTable())->where('event_id = ?', $eventId)
        );
        return $row ?: null;
    }

    /**
     * Marks an event as processed with its outcome and alert.
     *
     * @param int $eventId
     * @param string $outcome
     * @param int|null $alertId
     * @return void
     */
    public function markProcessed(int $eventId, string $outcome, ?int $alertId): void
    {
        $this->getConnection()->update(
            $this->getTable(),
            [
                'status' => self::STATUS_PROCESSED,
                'outcome' => $outcome,
                'alert_id' => $alertId,
                'error_message' => null,
                'processed_at' => gmdate('Y-m-d H:i:s'),
            ],
            ['event_id = ?' => $eventId]
        );
    }

    /**
     * Final: the payload itself is the problem, retrying cannot help.
     *
     * @param int $eventId
     * @param string $error
     * @return void
     */
    public function markRejected(int $eventId, string $error): void
    {
        $this->getConnection()->update(
            $this->getTable(),
            [
                'status' => self::STATUS_REJECTED,
                'error_message' => mb_substr($error, 0, self::MAX_ERROR_LENGTH),
                'processed_at' => gmdate('Y-m-d H:i:s'),
            ],
            ['event_id = ?' => $eventId]
        );
    }

    /**
     * Back to "received" so the rescue cron retries it, or "failed" once attempts are exhausted.
     *
     * @param int $eventId
     * @param string $error
     * @param int $maxAttempts
     * @return bool True if the event was given up on (status "failed").
     */
    public function markError(int $eventId, string $error, int $maxAttempts): bool
    {
        $event = $this->load($eventId);
        $failed = $event === null || (int)$event['attempts'] >= $maxAttempts;
        $this->getConnection()->update(
            $this->getTable(),
            [
                'status' => $failed ? self::STATUS_FAILED : self::STATUS_RECEIVED,
                'error_message' => mb_substr($error, 0, self::MAX_ERROR_LENGTH),
            ],
            ['event_id = ?' => $eventId]
        );
        return $failed;
    }

    /**
     * Returns the ids of received events still waiting for processing, oldest first.
     *
     * @param int $olderThanSeconds Only events received at least this long ago (fresh ones belong to the queue).
     * @param int $limit
     * @return int[]
     */
    public function findPendingIds(int $olderThanSeconds, int $limit): array
    {
        $connection = $this->getConnection();
        $select = $connection->select()
            ->from($this->getTable(), ['event_id'])
            ->where('status = ?', self::STATUS_RECEIVED)
            ->where('received_at <= ?', gmdate('Y-m-d H:i:s', time() - $olderThanSeconds))
            ->order('event_id ASC')
            ->limit($limit);
        return array_map('intval', $connection->fetchCol($select));
    }

    /**
     * Releases events left in "processing" by a worker that died (fatal error, killed container...).
     *
     * @param int $olderThanSeconds
     * @return int Released events.
     */
    public function releaseStuck(int $olderThanSeconds): int
    {
        return $this->getConnection()->update(
            $this->getTable(),
            ['status' => self::STATUS_RECEIVED],
            [
                'status = ?' => self::STATUS_PROCESSING,
                'locked_at <= ?' => gmdate('Y-m-d H:i:s', time() - $olderThanSeconds),
            ]
        );
    }

    /**
     * Returns the events linked to an alert.
     *
     * @param int $alertId
     * @return array[] Events of the alert, oldest first.
     */
    public function getByAlert(int $alertId): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()->from($this->getTable())->where('alert_id = ?', $alertId)->order('event_id ASC')
        );
    }

    /**
     * Deletes the events received more than the given number of days ago.
     *
     * @param int $days
     * @return int Deleted rows.
     */
    public function deleteOlderThan(int $days): int
    {
        return $this->batchDeleter->deleteOlderThan($this->getTable(), 'received_at', 'event_id', $days);
    }

    /**
     * Returns the id of the event with the given deduplication key, if any.
     *
     * @param string $dedupeKey
     * @return int|null
     */
    private function findIdByDedupeKey(string $dedupeKey): ?int
    {
        $connection = $this->getConnection();
        $id = $connection->fetchOne(
            $connection->select()->from($this->getTable(), ['event_id'])->where('dedupe_key = ?', $dedupeKey)
        );
        // fetchOne() returns false when there is no row, despite its "string" docblock.
        return is_numeric($id) ? (int)$id : null;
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
     * Returns the full name of the event table.
     *
     * @return string
     */
    private function getTable(): string
    {
        return $this->resourceConnection->getTableName(self::TABLE);
    }
}

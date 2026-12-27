<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Storage;

use MageLion\AiSentinel\Api\Data\SubjectInterface;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Sql\Expression;

/**
 * Persistence of normalized alerts and their subjects. Callers that read-then-write an alert
 * (open and closed notifications of the same issue can be processed concurrently) do it inside a
 * transaction using {@see findForUpdate()}.
 */
class AlertStorage
{
    public const TABLE = 'magelion_aisentinel_alert';
    public const SUBJECT_TABLE = 'magelion_aisentinel_alert_subject';

    private const SUMMARY_MAX_VALUES = 5;
    private const SUMMARY_MAX_LENGTH = 512;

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
     * Returns the database connection.
     *
     * @return AdapterInterface
     */
    public function getConnection(): AdapterInterface
    {
        return $this->resourceConnection->getConnection();
    }

    /**
     * Locks the row until the surrounding transaction ends.
     *
     * @param string $sourceCode
     * @param string $externalId
     * @return array|null
     */
    public function findForUpdate(string $sourceCode, string $externalId): ?array
    {
        $connection = $this->getConnection();
        $select = $connection->select()
            ->from($this->getTable(self::TABLE))
            ->where('source_code = ?', $sourceCode)
            ->where('external_id = ?', $externalId)
            ->forUpdate(true);
        return $connection->fetchRow($select) ?: null;
    }

    /**
     * Loads an alert row by id.
     *
     * @param int $alertId
     * @return array|null
     */
    public function load(int $alertId): ?array
    {
        $connection = $this->getConnection();
        return $connection->fetchRow(
            $connection->select()->from($this->getTable(self::TABLE))->where('alert_id = ?', $alertId)
        ) ?: null;
    }

    /**
     * Inserts an alert row with its creation and update times.
     *
     * @param array $data
     * @return int New alert id.
     */
    public function insert(array $data): int
    {
        /** @var \Magento\Framework\DB\Adapter\Pdo\Mysql $connection */
        $connection = $this->getConnection();
        $now = gmdate('Y-m-d H:i:s');
        $connection->insert($this->getTable(self::TABLE), $data + ['created_at' => $now, 'updated_at' => $now]);
        return (int)$connection->lastInsertId($this->getTable(self::TABLE));
    }

    /**
     * Updates an alert row and its update time.
     *
     * @param int $alertId
     * @param array $data
     * @return void
     */
    public function update(int $alertId, array $data): void
    {
        $this->getConnection()->update(
            $this->getTable(self::TABLE),
            $data + ['updated_at' => gmdate('Y-m-d H:i:s')],
            ['alert_id = ?' => $alertId]
        );
    }

    /**
     * Counts the alerts emailed in the last given seconds.
     *
     * @param int $seconds
     * @return int Alert emails sent in the last $seconds.
     */
    public function countEmailedSince(int $seconds): int
    {
        $connection = $this->getConnection();
        $select = $connection->select()
            ->from($this->getTable(self::TABLE), ['total' => new \Zend_Db_Expr('COUNT(*)')])
            ->where('notified_at >= ?', gmdate('Y-m-d H:i:s', time() - $seconds));
        return (int)$connection->fetchOne($select);
    }

    /**
     * Adds the subjects the alert does not have yet; existing ones keep their original first-seen data.
     *
     * @param int $alertId
     * @param SubjectInterface[] $subjects
     * @param string $state Alert state of the event reporting them.
     * @param int $eventId
     * @return int Number of subjects that were new for this alert.
     */
    public function addSubjects(int $alertId, array $subjects, string $state, int $eventId): int
    {
        if ($subjects === []) {
            return 0;
        }
        $now = gmdate('Y-m-d H:i:s');
        $rows = [];
        foreach ($subjects as $subject) {
            $rows[] = [
                'alert_id' => $alertId,
                'type' => $subject->getType(),
                'value' => $subject->getValue(),
                'first_seen_state' => $state,
                'first_event_id' => $eventId,
                'created_at' => $now,
            ];
        }
        // "alert_id = VALUES(alert_id)" is a no-op update: existing rows stay untouched, and MySQL
        // reports 0 affected rows for them, so the return value counts only the inserted subjects.
        return (int)$this->getConnection()->insertOnDuplicate(
            $this->getTable(self::SUBJECT_TABLE),
            $rows,
            ['alert_id']
        );
    }

    /**
     * Returns the subject rows of an alert, grouped by type.
     *
     * @param int $alertId
     * @return array[]
     */
    public function getSubjects(int $alertId): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()
                ->from($this->getTable(self::SUBJECT_TABLE))
                ->where('alert_id = ?', $alertId)
                ->order(['type ASC', 'subject_id ASC'])
        );
    }

    /**
     * Denormalized "1.2.3.4, 5.6.7.8 (+3)" text so grids can show and filter subjects without a join.
     *
     * IPs first: they are what the alert is usually about.
     *
     * @param int $alertId
     * @return string|null
     */
    public function buildSubjectsSummary(int $alertId): ?string
    {
        $subjects = $this->getSubjects($alertId);
        usort(
            $subjects,
            static fn(array $a, array $b): int => (int)($b['type'] === SubjectInterface::TYPE_IP)
                <=> (int)($a['type'] === SubjectInterface::TYPE_IP)
        );
        if ($subjects === []) {
            return null;
        }
        $values = array_column(array_slice($subjects, 0, self::SUMMARY_MAX_VALUES), 'value');
        $summary = implode(', ', $values);
        $remaining = count($subjects) - count($values);
        if ($remaining > 0) {
            $summary .= sprintf(' (+%d)', $remaining);
        }
        return mb_substr($summary, 0, self::SUMMARY_MAX_LENGTH);
    }

    /**
     * Saves the severity level of each subject, one query per level.
     *
     * @param int[] $levels Subject id => severity level.
     * @return void
     */
    public function updateSubjectSeverities(array $levels): void
    {
        $byLevel = [];
        foreach ($levels as $subjectId => $level) {
            $byLevel[$level][] = $subjectId;
        }
        foreach ($byLevel as $level => $subjectIds) {
            $this->getConnection()->update(
                $this->getTable(self::SUBJECT_TABLE),
                ['severity' => $level],
                ['subject_id IN (?)' => $subjectIds]
            );
        }
    }

    /**
     * Updates a subject row.
     *
     * @param int $subjectId
     * @param array $data
     * @return void
     */
    public function updateSubject(int $subjectId, array $data): void
    {
        $this->getConnection()->update(
            $this->getTable(self::SUBJECT_TABLE),
            $data,
            ['subject_id = ?' => $subjectId]
        );
    }

    /**
     * Flags every subject of the alert as notified, including for automatic blocks.
     *
     * @param int $alertId
     * @return void
     */
    public function markSubjectsNotified(int $alertId): void
    {
        $this->getConnection()->update(
            $this->getTable(self::SUBJECT_TABLE),
            ['notified' => 1, 'autoblock_notified' => 1],
            ['alert_id = ?' => $alertId]
        );
    }

    /**
     * Takes the follow-up of an alert for the caller.
     *
     * A claim older than $staleSeconds is considered abandoned (dead worker) and can be taken over.
     *
     * @param int $alertId
     * @param int $staleSeconds
     * @return bool
     */
    public function claimFollowUp(int $alertId, int $staleSeconds): bool
    {
        $now = time();
        return $this->getConnection()->update(
            $this->getTable(self::TABLE),
            ['followup_locked_at' => gmdate('Y-m-d H:i:s', $now)],
            [
                'alert_id = ?' => $alertId,
                'followup_pending = ?' => 1,
                'followup_locked_at IS NULL OR followup_locked_at < ?' => gmdate('Y-m-d H:i:s', $now - $staleSeconds),
            ]
        ) > 0;
    }

    /**
     * Clears the follow-up only if no notification arrived since it was read.
     *
     * Otherwise just releases the claim so the caller (or the rescue cron) runs it again.
     *
     * @param int $alertId
     * @param int $version followup_version read when the follow-up started.
     * @return bool True if it was cleared.
     */
    public function completeFollowUp(int $alertId, int $version): bool
    {
        $connection = $this->getConnection();
        $cleared = $connection->update(
            $this->getTable(self::TABLE),
            [
                'followup_pending' => 0,
                'followup_trigger' => null,
                'followup_attempts' => 0,
                'followup_locked_at' => null,
                'followup_error' => null,
            ],
            ['alert_id = ?' => $alertId, 'followup_version = ?' => $version]
        ) > 0;
        if (!$cleared) {
            $connection->update(
                $this->getTable(self::TABLE),
                ['followup_locked_at' => null],
                ['alert_id = ?' => $alertId]
            );
        }
        return $cleared;
    }

    /**
     * Records a failed follow-up attempt and gives up after the maximum attempts.
     *
     * @param int $alertId
     * @param string $error
     * @param int $maxAttempts
     * @return bool True if it was given up on (no more retries).
     */
    public function failFollowUp(int $alertId, string $error, int $maxAttempts): bool
    {
        $connection = $this->getConnection();
        $connection->update(
            $this->getTable(self::TABLE),
            [
                'followup_attempts' => new Expression('followup_attempts + 1'),
                'followup_locked_at' => null,
                'followup_error' => mb_substr($error, 0, 4000),
            ],
            ['alert_id = ?' => $alertId]
        );
        return $connection->update(
            $this->getTable(self::TABLE),
            ['followup_pending' => 0],
            ['alert_id = ?' => $alertId, 'followup_attempts >= ?' => $maxAttempts]
        ) > 0;
    }

    /**
     * Returns the ids of alerts whose follow-up is still pending, oldest first.
     *
     * @param int $olderThanSeconds Only alerts last changed before this, so the normal path has had its chance.
     * @param int $limit
     * @return int[]
     */
    public function findFollowUpPendingIds(int $olderThanSeconds, int $limit): array
    {
        $connection = $this->getConnection();
        return array_map('intval', $connection->fetchCol(
            $connection->select()
                ->from($this->getTable(self::TABLE), ['alert_id'])
                ->where('followup_pending = ?', 1)
                ->where('updated_at < ?', gmdate('Y-m-d H:i:s', time() - $olderThanSeconds))
                ->order('alert_id ASC')
                ->limit($limit)
        ));
    }

    /**
     * Returns a batch of alert ids above the given id.
     *
     * @param int $afterId
     * @param int $limit
     * @return int[] Alert ids above $afterId, ascending (for batched iteration).
     */
    public function findIdsAfter(int $afterId, int $limit): array
    {
        $connection = $this->getConnection();
        return array_map('intval', $connection->fetchCol(
            $connection->select()
                ->from($this->getTable(self::TABLE), ['alert_id'])
                ->where('alert_id > ?', $afterId)
                ->order('alert_id ASC')
                ->limit($limit)
        ));
    }

    /**
     * Returns the alerts waiting for the digest.
     *
     * @param int $limit
     * @return array[] Alert rows waiting for the digest, most severe first.
     */
    public function findDigestPending(int $limit): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()
                ->from($this->getTable(self::TABLE))
                ->where('digest_pending = ?', 1)
                ->order(['severity DESC', 'alert_id ASC'])
                ->limit($limit)
        );
    }

    /**
     * Flags the alerts as included in a digest.
     *
     * @param int[] $alertIds
     * @return void
     */
    public function markDigested(array $alertIds): void
    {
        if ($alertIds === []) {
            return;
        }
        $this->getConnection()->update(
            $this->getTable(self::TABLE),
            ['digest_pending' => 0, 'digested_at' => gmdate('Y-m-d H:i:s')],
            ['alert_id IN (?)' => $alertIds]
        );
    }

    /**
     * Deletes the alerts not updated in the given number of days.
     *
     * @param int $days
     * @return int Deleted alerts (subjects go with them through the foreign key).
     */
    public function deleteNotUpdatedSince(int $days): int
    {
        return $this->batchDeleter->deleteOlderThan($this->getTable(self::TABLE), 'updated_at', 'alert_id', $days);
    }

    /**
     * Returns the full table name, with prefix.
     *
     * @param string $table
     * @return string
     */
    private function getTable(string $table): string
    {
        return $this->resourceConnection->getTableName($table);
    }
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Audit;

use MageLion\AiSentinel\Model\Storage\BatchDeleter;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Serialize\Serializer\Json;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Append-only audit trail of what the module did and why. Entries are only ever inserted (and
 * removed by the retention cron), never updated.
 *
 * A failure to write the audit row is logged but does not abort the operation being audited:
 * losing an alert because the audit insert failed would be worse than a missing audit line.
 */
class AuditLogger
{
    public const TABLE = 'magelion_aisentinel_audit';

    public const ACTOR_SYSTEM = 'system';
    public const ACTOR_CRON = 'cron';
    public const ACTOR_CLI = 'cli';

    public const ENTITY_EVENT = 'event';
    public const ENTITY_ALERT = 'alert';
    public const ENTITY_MITIGATION = 'mitigation';
    public const ENTITY_ALLOWLIST = 'allowlist';
    public const ENTITY_PATH_RULE = 'path_rule';

    private const MAX_MESSAGE_LENGTH = 1024;

    /**
     * @param ResourceConnection $resourceConnection
     * @param Json $json
     * @param LoggerInterface $logger
     * @param BatchDeleter $batchDeleter
     */
    public function __construct(
        private readonly ResourceConnection $resourceConnection,
        private readonly Json $json,
        private readonly LoggerInterface $logger,
        private readonly BatchDeleter $batchDeleter
    ) {
    }

    /**
     * Writes an entry to the audit log.
     *
     * @param string $action Dotted code, e.g. "alert.opened".
     * @param string $message Human-readable, shown in the audit grid.
     * @param string|null $entityType One of the ENTITY_* constants.
     * @param int|null $entityId
     * @param array $data Extra details, stored as JSON.
     * @param string $actor One of the ACTOR_* constants, or "admin:<username>".
     * @return void
     */
    public function log(
        string $action,
        string $message,
        ?string $entityType = null,
        ?int $entityId = null,
        array $data = [],
        string $actor = self::ACTOR_SYSTEM
    ): void {
        try {
            $this->resourceConnection->getConnection()->insert(
                $this->resourceConnection->getTableName(self::TABLE),
                [
                    'actor' => mb_substr($actor, 0, 128),
                    'action' => mb_substr($action, 0, 64),
                    'entity_type' => $entityType,
                    'entity_id' => $entityId,
                    'message' => mb_substr($message, 0, self::MAX_MESSAGE_LENGTH),
                    'data' => $data === [] ? null : $this->json->serialize($data),
                    'created_at' => gmdate('Y-m-d H:i:s'),
                ]
            );
        } catch (Throwable $exception) {
            $this->logger->error(sprintf(
                'Could not write audit entry "%s" (%s): %s',
                $action,
                $message,
                $exception->getMessage()
            ));
        }
    }

    /**
     * Deletes the audit entries older than the given number of days.
     *
     * @param int $days
     * @return int Deleted rows.
     */
    public function deleteOlderThan(int $days): int
    {
        return $this->batchDeleter->deleteOlderThan(
            $this->resourceConnection->getTableName(self::TABLE),
            'created_at',
            'audit_id',
            $days
        );
    }
}

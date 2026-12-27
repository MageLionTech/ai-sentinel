<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Cron;

use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Audit\AuditLogger;
use MageLion\AiSentinel\Model\Storage\AlertStorage;
use MageLion\AiSentinel\Model\Storage\EventStorage;
use Psr\Log\LoggerInterface;

/**
 * Applies the retention settings. 0 days means "keep forever" for that table.
 */
class Cleanup
{
    /**
     * @param Config $config
     * @param EventStorage $eventStorage
     * @param AlertStorage $alertStorage
     * @param AuditLogger $auditLogger
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly Config $config,
        private readonly EventStorage $eventStorage,
        private readonly AlertStorage $alertStorage,
        private readonly AuditLogger $auditLogger,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Deletes events, alerts and audit rows older than their retention period.
     *
     * @return void
     */
    public function execute(): void
    {
        $deleted = [];
        if (($days = $this->config->getEventRetentionDays()) > 0) {
            $deleted['events'] = $this->eventStorage->deleteOlderThan($days);
        }
        if (($days = $this->config->getAlertRetentionDays()) > 0) {
            $deleted['alerts'] = $this->alertStorage->deleteNotUpdatedSince($days);
        }
        if (($days = $this->config->getAuditRetentionDays()) > 0) {
            $deleted['audit'] = $this->auditLogger->deleteOlderThan($days);
        }
        $deleted = array_filter($deleted);
        if ($deleted !== []) {
            $this->logger->info('Retention cleanup: ' . http_build_query($deleted, '', ', '));
            $this->auditLogger->log(
                'retention.cleanup',
                'Retention cleanup deleted old rows.',
                null,
                null,
                $deleted,
                AuditLogger::ACTOR_CRON
            );
        }
    }
}

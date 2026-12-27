<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Cron;

use MageLion\AiSentinel\Model\Processing\AlertFollowUp;
use MageLion\AiSentinel\Model\Processing\EventProcessor;
use MageLion\AiSentinel\Model\Storage\AlertStorage;
use MageLion\AiSentinel\Model\Storage\EventStorage;
use Psr\Log\LoggerInterface;

/**
 * Rescue path for events the queue did not process: never published, consumer not running, or a
 * worker that died mid-way. The queue consumer stays the normal path; this only picks up events
 * that have been waiting longer than a consumer run would take.
 *
 * Also retries the alert follow-ups (analysis and notification) that failed or were interrupted.
 */
class ProcessPendingEvents
{
    private const PENDING_MIN_AGE_SECONDS = 120;
    private const STUCK_PROCESSING_SECONDS = 900;
    private const BATCH_SIZE = 50;

    /**
     * @param EventStorage $eventStorage
     * @param EventProcessor $eventProcessor
     * @param AlertStorage $alertStorage
     * @param AlertFollowUp $alertFollowUp
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly EventStorage $eventStorage,
        private readonly EventProcessor $eventProcessor,
        private readonly AlertStorage $alertStorage,
        private readonly AlertFollowUp $alertFollowUp,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Processes the pending events and the pending alert follow-ups.
     *
     * @return void
     */
    public function execute(): void
    {
        $this->processPendingEvents();
        $this->processPendingFollowUps();
    }

    /**
     * Releases stuck events and processes the events still pending.
     *
     * @return void
     */
    private function processPendingEvents(): void
    {
        $released = $this->eventStorage->releaseStuck(self::STUCK_PROCESSING_SECONDS);
        if ($released > 0) {
            $this->logger->warning(sprintf('Released %d event(s) stuck in "processing".', $released));
        }
        $processed = 0;
        foreach ($this->eventStorage->findPendingIds(self::PENDING_MIN_AGE_SECONDS, self::BATCH_SIZE) as $eventId) {
            if ($this->eventProcessor->process($eventId) !== null) {
                $processed++;
            }
        }
        if ($processed > 0) {
            $this->logger->info(sprintf('Rescue cron processed %d pending event(s).', $processed));
        }
    }

    /**
     * Runs the alert follow-ups still pending.
     *
     * @return void
     */
    private function processPendingFollowUps(): void
    {
        $followUps = 0;
        foreach ($this->alertStorage->findFollowUpPendingIds(
            self::PENDING_MIN_AGE_SECONDS,
            self::BATCH_SIZE
        ) as $alertId) {
            if ($this->alertFollowUp->run($alertId)) {
                $followUps++;
            }
        }
        if ($followUps > 0) {
            $this->logger->info(sprintf('Rescue cron completed %d pending alert follow-up(s).', $followUps));
        }
    }
}

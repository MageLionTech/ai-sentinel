<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Processing;

use MageLion\AiSentinel\Model\Ai\AiAnalyzer;
use MageLion\AiSentinel\Model\Analysis\AlertAnalyzer;
use MageLion\AiSentinel\Model\AutoBlock\AutoBlocker;
use MageLion\AiSentinel\Model\Audit\AuditLogger;
use MageLion\AiSentinel\Model\Notification\AlertNotifier;
use MageLion\AiSentinel\Model\Storage\AlertStorage;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * What happens to an alert after a notification of the source was recorded: analyse it again with
 * the rules, ask the AI for its verdict, let the automatic blocking act on it (critical attacks), and
 * decide/send the notification, which then includes both. The AI never throws and has its own timeout:
 * a failing AI only means an email without its section, never a lost or blocked email. Runs right after
 * the event is processed and, if that fails or the worker dies, from the rescue cron.
 *
 * Only one caller at a time works on an alert (claim), and it only marks the follow-up done if no
 * new notification arrived meanwhile (version check); otherwise it runs again with the new data.
 * Never throws: failures are stored in the alert and retried up to MAX_ATTEMPTS.
 */
class AlertFollowUp
{
    public const MAX_ATTEMPTS = 3;

    /**
     * A claim older than this belongs to a worker that died.
     */
    private const STALE_CLAIM_SECONDS = 900;

    /**
     * Rounds per call when notifications keep arriving while it runs; the rescue cron takes the rest.
     */
    private const MAX_ROUNDS = 3;

    /**
     * @param AlertStorage $alertStorage
     * @param AlertAnalyzer $analyzer
     * @param AlertNotifier $notifier
     * @param AiAnalyzer $aiAnalyzer
     * @param AutoBlocker $autoBlocker
     * @param AuditLogger $auditLogger
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly AlertStorage $alertStorage,
        private readonly AlertAnalyzer $analyzer,
        private readonly AlertNotifier $notifier,
        private readonly AiAnalyzer $aiAnalyzer,
        private readonly AutoBlocker $autoBlocker,
        private readonly AuditLogger $auditLogger,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Runs the analysis, AI verdict, automatic blocking and notification of an alert.
     *
     * @param int $alertId
     * @return bool True if the follow-up is done (or there was none to do).
     */
    public function run(int $alertId): bool
    {
        for ($round = 1; $round <= self::MAX_ROUNDS; $round++) {
            if (!$this->alertStorage->claimFollowUp($alertId, self::STALE_CLAIM_SECONDS)) {
                // Nothing pending, or another worker has it (and will see anything new: version check).
                return true;
            }
            $alert = $this->alertStorage->load($alertId);
            if ($alert === null) {
                return true;
            }
            try {
                $this->analyzer->analyze($alertId);
                // Never throws; its failures are stored as AI analysis attempts, not retried here.
                $this->aiAnalyzer->analyzeForTrigger($alertId, $alert['followup_trigger']);
                // Never throws either; decisions are stored per subject.
                $this->autoBlocker->handle($alertId, $alert['followup_trigger']);
                $this->notifier->handle($alertId, $alert['followup_trigger']);
            } catch (Throwable $exception) {
                $this->handleError($alertId, $exception);
                return false;
            }
            if ($this->alertStorage->completeFollowUp($alertId, (int)$alert['followup_version'])) {
                return true;
            }
        }
        return false;
    }

    /**
     * Stores and logs a failed follow-up, auditing it when it is not retried anymore.
     *
     * @param int $alertId
     * @param Throwable $exception
     * @return void
     */
    private function handleError(int $alertId, Throwable $exception): void
    {
        try {
            $gaveUp = $this->alertStorage->failFollowUp($alertId, $exception->getMessage(), self::MAX_ATTEMPTS);
        } catch (Throwable $storageException) {
            $this->logger->error(sprintf(
                'Could not store the follow-up error of alert %d: %s',
                $alertId,
                $storageException->getMessage()
            ));
            $gaveUp = false;
        }
        $this->logger->error(sprintf(
            'Follow-up of alert %d failed (%s): %s',
            $alertId,
            $gaveUp ? 'giving up' : 'will retry',
            $exception->getMessage()
        ), ['exception' => $exception]);
        if ($gaveUp) {
            $this->auditLogger->log(
                'alert.followup_failed',
                sprintf(
                    'Analysis/notification of alert %d failed %d times, not retried anymore: %s',
                    $alertId,
                    self::MAX_ATTEMPTS,
                    $exception->getMessage()
                ),
                AuditLogger::ENTITY_ALERT,
                $alertId
            );
        }
    }
}

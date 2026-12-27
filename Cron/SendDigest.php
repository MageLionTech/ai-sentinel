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
use MageLion\AiSentinel\Model\Notification\Mailer;
use MageLion\AiSentinel\Model\Storage\AlertStorage;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Emails one summary of the alerts whose level is configured as "digest" and that were not emailed
 * individually. Schedule: "magelion_aisentinel/notification/digest_schedule".
 */
class SendDigest
{
    /**
     * More than this in one digest means something is wrong; the rest goes in the next one.
     */
    private const MAX_ALERTS = 200;

    /**
     * @param Config $config
     * @param AlertStorage $alertStorage
     * @param Mailer $mailer
     * @param AuditLogger $auditLogger
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly Config $config,
        private readonly AlertStorage $alertStorage,
        private readonly Mailer $mailer,
        private readonly AuditLogger $auditLogger,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Sends the digest email with the alerts pending notification.
     *
     * @return void
     */
    public function execute(): void
    {
        if (!$this->config->isEnabled() || !$this->config->isNotificationEnabled()) {
            return;
        }
        $alerts = $this->alertStorage->findDigestPending(self::MAX_ALERTS);
        if ($alerts === []) {
            return;
        }
        try {
            $this->mailer->sendDigest($alerts);
        } catch (Throwable $exception) {
            // The alerts stay pending: the next run includes them.
            $this->logger->error('Could not send the digest: ' . $exception->getMessage(), ['exception' => $exception]);
            return;
        }
        $alertIds = array_map(static fn(array $alert): int => (int)$alert['alert_id'], $alerts);
        $this->alertStorage->markDigested($alertIds);
        $this->auditLogger->log(
            'notification.digest',
            sprintf('Digest sent with %d alert(s).', count($alertIds)),
            null,
            null,
            ['alert_ids' => $alertIds],
            AuditLogger::ACTOR_CRON
        );
    }
}

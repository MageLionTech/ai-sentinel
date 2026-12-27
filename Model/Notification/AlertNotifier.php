<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Notification;

use MageLion\AiSentinel\Api\Data\NormalizedAlertInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Analysis\Severity;
use MageLion\AiSentinel\Model\Audit\AuditLogger;
use MageLion\AiSentinel\Model\Config\Source\NotificationAction;
use MageLion\AiSentinel\Model\Processing\Outcome;
use MageLion\AiSentinel\Model\Storage\AlertStorage;
use Magento\Framework\Exception\LocalizedException;
use Psr\Log\LoggerInterface;

/**
 * Decides whether an analysed alert is emailed now, left for the digest or only recorded, from the
 * action configured for its severity level, and sends it.
 *
 * An email is due when the alert reaches an "email" level it was not emailed at yet, or when one of
 * its subjects is at an "email" level and was never included in an email. That covers, with one rule:
 *  - the first notification (opened, or closed without a previous opening: nobody heard of it yet,
 *    so it is emailed as if it were an opening even if closure emails are off);
 *  - an escalation (higher severity, new IPs) of an alert already emailed;
 *  - IPs first reported by the closing notification.
 * An automatic block (phase 5) is always emailed once, whatever the level's action.
 * Otherwise, a closure is only emailed when "email on close" is on and the alert had been emailed.
 */
class AlertNotifier
{
    /**
     * Triggers that may add an alert to the digest (a closure alone never does).
     */
    private const DIGEST_TRIGGERS = [Outcome::OPENED, Outcome::CLOSED_WITHOUT_OPEN, Outcome::UPDATED];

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
     * Emails the alert, queues it for the digest or does nothing, depending on the configuration.
     *
     * @param int $alertId
     * @param string|null $trigger Outcome that requested the follow-up (see AlertRecorder); null when
     *     the notification cannot lead to an email (late opening, repeated closure).
     * @return void
     * @throws LocalizedException When the email cannot be sent (the follow-up retries it).
     */
    public function handle(int $alertId, ?string $trigger): void
    {
        if ($trigger === null || !$this->config->isEnabled() || !$this->config->isNotificationEnabled()) {
            return;
        }
        $alert = $this->alertStorage->load($alertId);
        if ($alert === null || $alert['severity'] === null) {
            return;
        }
        if ($this->config->getNotificationRecipients() === []) {
            $this->logger->warning(sprintf('Alert %d not notified: no recipients are configured.', $alertId));
            return;
        }

        $severity = (int)$alert['severity'];
        $subjects = $this->alertStorage->getSubjects($alertId);
        if ($this->isEmailDue($alert, $subjects)) {
            if (!$this->isForced($alert, $subjects) && $this->isThrottled()) {
                // A flood of alerts (a leaked secret, a misconfigured condition) must not flood the
                // inboxes: the rest of the hour goes to the digest. Automatic blocks are never held back.
                $this->logger->warning(
                    sprintf('Alert %d held for the digest: the hourly email limit was reached.', $alertId)
                );
                $this->alertStorage->update($alertId, ['digest_pending' => 1]);
                return;
            }
            $this->email($alert, $subjects, $this->resolveKind($trigger, $alert));
            return;
        }
        if ($trigger === Outcome::CLOSED
            && $this->config->isClosedNotificationEnabled()
            && $alert['notified_level'] !== null
            && $alert['closed_notified_at'] === null
        ) {
            $this->email($alert, $subjects, NotificationKind::CLOSED);
            return;
        }
        if (in_array($trigger, self::DIGEST_TRIGGERS, true)
            && $this->config->getLevelAction($severity) === NotificationAction::DIGEST
            && $alert['notified_level'] === null
            && $alert['digested_at'] === null
            && (int)$alert['digest_pending'] === 0
        ) {
            $this->alertStorage->update($alertId, ['digest_pending' => 1]);
        }
    }

    /**
     * Checks whether the alert or one of its subjects requires an email now.
     *
     * @param array $alert
     * @param array[] $subjects
     * @return bool
     */
    private function isEmailDue(array $alert, array $subjects): bool
    {
        if ((int)$alert['autoblock_email_pending'] === 1) {
            // An automatic rule block is always emailed, whatever the level's action.
            return true;
        }
        $severity = (int)$alert['severity'];
        if ($this->config->getLevelAction($severity) === NotificationAction::EMAIL
            && ($alert['notified_level'] === null || $severity > (int)$alert['notified_level'])
        ) {
            return true;
        }
        foreach ($subjects as $subject) {
            if ((int)$subject['autoblock_notified'] === 0) {
                // An automatic block is always emailed, whatever the level's action.
                return true;
            }
            if ((int)$subject['notified'] === 0
                && $subject['severity'] !== null
                && $this->config->getLevelAction((int)$subject['severity']) === NotificationAction::EMAIL
            ) {
                return true;
            }
        }
        return false;
    }

    /**
     * Checks whether the email reports an automatic block, which is never held back.
     *
     * @param array $alert
     * @param array[] $subjects
     * @return bool Whether the email reports an automatic block (always sent).
     */
    private function isForced(array $alert, array $subjects): bool
    {
        if ((int)$alert['autoblock_email_pending'] === 1) {
            return true;
        }
        foreach ($subjects as $subject) {
            if ((int)$subject['autoblock_notified'] === 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * Checks whether the hourly email limit has been reached.
     *
     * @return bool
     */
    private function isThrottled(): bool
    {
        $max = $this->config->getMaxEmailsPerHour();
        return $max > 0 && $this->alertStorage->countEmailedSince(3600) >= $max;
    }

    /**
     * Picks the notification kind for the trigger and the alert state.
     *
     * @param string $trigger
     * @param array $alert
     * @return string
     */
    private function resolveKind(string $trigger, array $alert): string
    {
        if ((int)$alert['closed_without_open'] === 1 && $alert['notified_level'] === null) {
            return NotificationKind::CLOSED_WITHOUT_OPEN;
        }
        return match ($trigger) {
            Outcome::UPDATED => $alert['notified_level'] === null
                ? NotificationKind::OPENED
                : NotificationKind::ESCALATED,
            Outcome::CLOSED => NotificationKind::CLOSED_UNNOTIFIED,
            default => NotificationKind::OPENED,
        };
    }

    /**
     * Sends the alert email and records what was notified.
     *
     * @param array $alert
     * @param array[] $subjects
     * @param string $kind
     * @return void
     * @throws LocalizedException
     */
    private function email(array $alert, array $subjects, string $kind): void
    {
        $alertId = (int)$alert['alert_id'];
        $this->mailer->sendAlert($alert, $subjects, $kind);

        $severity = (int)$alert['severity'];
        $now = gmdate('Y-m-d H:i:s');
        $changes = ['notified_at' => $now, 'digest_pending' => 0, 'autoblock_email_pending' => 0];
        if ($kind === NotificationKind::CLOSED || $alert['state'] === NormalizedAlertInterface::STATE_CLOSED) {
            // The email already showed it closed: its closure must not be emailed again.
            $changes['closed_notified_at'] = $now;
        }
        if ($alert['notified_level'] === null || $severity > (int)$alert['notified_level']) {
            $changes['notified_level'] = $severity;
        }
        $this->alertStorage->update($alertId, $changes);
        $this->alertStorage->markSubjectsNotified($alertId);

        $this->auditLogger->log(
            'notification.sent',
            sprintf(
                'Email sent (%s, %s): %s',
                $kind,
                Severity::getCode($severity),
                $alert['title'] ?? $alert['external_id']
            ),
            AuditLogger::ENTITY_ALERT,
            $alertId,
            [
                'kind' => $kind,
                'severity' => $severity,
                'recipients' => count($this->config->getNotificationRecipients()),
            ]
        );
    }
}

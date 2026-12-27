<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Processing;

use MageLion\AiSentinel\Api\Data\NormalizedAlertInterface;
use MageLion\AiSentinel\Model\Audit\AuditLogger;
use MageLion\AiSentinel\Model\Storage\AlertStorage;
use Magento\Framework\DB\Adapter\DuplicateException;
use Magento\Framework\DB\Sql\Expression;
use Magento\Framework\Serialize\Serializer\Json;
use Throwable;

/**
 * Applies one normalized notification to its alert row: creates it, or moves it through its states.
 * The alert row is locked for the whole read-modify-write, so the open and the closed notification
 * of the same issue can be processed concurrently without losing either.
 */
class AlertRecorder
{
    /**
     * Two concurrent first notifications of the same alert: one insert loses on the unique key and
     * has to re-read the row the other one created.
     */
    private const MAX_ATTEMPTS = 2;

    /**
     * Outcomes that ask the follow-up to consider a notification, strongest first. When several
     * notifications arrive before the follow-up runs, the strongest one is kept: the email always
     * shows the alert's current state anyway, and an unsent opening must not become a mere closure.
     */
    private const TRIGGER_PRIORITY = [
        Outcome::CLOSED_WITHOUT_OPEN,
        Outcome::OPENED,
        Outcome::UPDATED,
        Outcome::CLOSED,
    ];

    /**
     * @param AlertStorage $alertStorage
     * @param AuditLogger $auditLogger
     * @param Json $json
     */
    public function __construct(
        private readonly AlertStorage $alertStorage,
        private readonly AuditLogger $auditLogger,
        private readonly Json $json
    ) {
    }

    /**
     * Records a normalized alert in a transaction, retrying on concurrent inserts.
     *
     * @param NormalizedAlertInterface $alert
     * @param int $eventId
     * @return array{alert_id: int, outcome: string, new_subjects: int}
     * @throws Throwable
     */
    public function record(NormalizedAlertInterface $alert, int $eventId): array
    {
        $connection = $this->alertStorage->getConnection();
        for ($attempt = 1;; $attempt++) {
            $connection->beginTransaction();
            try {
                $result = $this->apply($alert, $eventId);
                $connection->commit();
            } catch (DuplicateException $exception) {
                $connection->rollBack();
                if ($attempt >= self::MAX_ATTEMPTS) {
                    throw $exception;
                }
                continue;
            } catch (Throwable $exception) {
                $connection->rollBack();
                throw $exception;
            }

            $this->audit($alert, $result);
            return $result;
        }
    }

    /**
     * Creates or updates the alert and adds its new subjects.
     *
     * @param NormalizedAlertInterface $alert
     * @param int $eventId
     * @return array{alert_id: int, outcome: string, new_subjects: int}
     */
    private function apply(NormalizedAlertInterface $alert, int $eventId): array
    {
        $existing = $this->alertStorage->findForUpdate($alert->getSourceCode(), $alert->getExternalId());
        [$alertId, $outcome] = $existing === null
            ? $this->create($alert, $eventId)
            : $this->transition($existing, $alert, $eventId);

        $newSubjects = $this->alertStorage->addSubjects($alertId, $alert->getSubjects(), $alert->getState(), $eventId);
        if ($newSubjects > 0) {
            $this->alertStorage->update($alertId, [
                'subjects_summary' => $this->alertStorage->buildSubjectsSummary($alertId),
            ]);
        }

        return ['alert_id' => $alertId, 'outcome' => $outcome, 'new_subjects' => $newSubjects];
    }

    /**
     * First notification of an alert.
     *
     * @param NormalizedAlertInterface $alert
     * @param int $eventId
     * @return array{0: int, 1: string} Alert id and outcome.
     */
    private function create(NormalizedAlertInterface $alert, int $eventId): array
    {
        $isClosing = $alert->getState() === NormalizedAlertInterface::STATE_CLOSED;
        $now = gmdate('Y-m-d H:i:s');
        $alertId = $this->alertStorage->insert($this->describe($alert) + [
            'source_code' => $alert->getSourceCode(),
            'external_id' => $alert->getExternalId(),
            'state' => $alert->getState(),
            'closed_without_open' => (int)$isClosing,
            'opened_at' => $alert->getOpenedAt() ?? ($isClosing ? null : $now),
            'closed_at' => $isClosing ? ($alert->getClosedAt() ?? $now) : null,
            'first_event_id' => $eventId,
            'last_event_id' => $eventId,
            'followup_pending' => 1,
            'followup_version' => 1,
            'followup_trigger' => $isClosing ? Outcome::CLOSED_WITHOUT_OPEN : Outcome::OPENED,
        ]);
        return [$alertId, $isClosing ? Outcome::CLOSED_WITHOUT_OPEN : Outcome::OPENED];
    }

    /**
     * Later notification of an alert already stored (and locked by the caller).
     *
     * @param array $existing Alert row.
     * @param NormalizedAlertInterface $alert
     * @param int $eventId
     * @return array{0: int, 1: string} Alert id and outcome.
     */
    private function transition(array $existing, NormalizedAlertInterface $alert, int $eventId): array
    {
        $alertId = (int)$existing['alert_id'];
        $wasOpen = $existing['state'] === NormalizedAlertInterface::STATE_OPEN;
        $isClosing = $alert->getState() === NormalizedAlertInterface::STATE_CLOSED;
        $changes = ['last_event_id' => $eventId];

        if ($wasOpen && $isClosing) {
            // The analysed context is the one of the opening: keep it, only close.
            $changes += [
                'state' => NormalizedAlertInterface::STATE_CLOSED,
                'closed_at' => $alert->getClosedAt() ?? gmdate('Y-m-d H:i:s'),
            ];
            $outcome = Outcome::CLOSED;
        } elseif ($wasOpen) {
            $changes += $this->describe($alert);
            $outcome = Outcome::UPDATED;
        } elseif ($isClosing) {
            $outcome = Outcome::REPEATED_CLOSE;
        } else {
            // Open after close: record when it opened, but the alert stays closed.
            $changes += $this->lateOpenChanges($existing, $alert);
            $outcome = Outcome::LATE_OPEN;
        }
        // Every notification may have changed the data (subjects, context): analyse again.
        $changes += [
            'followup_pending' => 1,
            'followup_version' => new Expression('followup_version + 1'),
            'followup_attempts' => 0,
            'followup_trigger' => $this->strongestTrigger($existing['followup_trigger'], $outcome),
        ];
        $this->alertStorage->update($alertId, $changes);
        return [$alertId, $outcome];
    }

    /**
     * Returns the highest-priority trigger between the pending one and the outcome.
     *
     * @param string|null $pending Trigger already waiting for the follow-up.
     * @param string $outcome
     * @return string|null
     */
    private function strongestTrigger(?string $pending, string $outcome): ?string
    {
        foreach (self::TRIGGER_PRIORITY as $trigger) {
            if ($pending === $trigger || $outcome === $trigger) {
                return $trigger;
            }
        }
        return null;
    }

    /**
     * Returns the alert changes to apply when its opening arrives after its closing.
     *
     * @param array $existing
     * @param NormalizedAlertInterface $alert
     * @return array Only fills what the closed notification could not provide.
     */
    private function lateOpenChanges(array $existing, NormalizedAlertInterface $alert): array
    {
        $changes = [];
        if ($existing['opened_at'] === null) {
            $changes['opened_at'] = $alert->getOpenedAt() ?? gmdate('Y-m-d H:i:s');
        }
        if ($existing['context'] === null) {
            $changes['context'] = $this->describe($alert)['context'];
        }
        return $changes;
    }

    /**
     * Descriptive columns refreshed by every "open" notification (the source may change the priority).
     *
     * @param NormalizedAlertInterface $alert
     * @return array
     */
    private function describe(NormalizedAlertInterface $alert): array
    {
        return [
            'title' => $alert->getTitle(),
            'condition_name' => $alert->getConditionName(),
            'condition_ref' => $alert->getConditionRef(),
            'source_priority' => $alert->getSourcePriority(),
            'source_url' => $alert->getSourceUrl(),
            'context' => $alert->getContext() === [] ? null : $this->json->serialize($alert->getContext()),
        ];
    }

    /**
     * Writes the audit log entry for the outcome of a recorded alert.
     *
     * @param NormalizedAlertInterface $alert
     * @param array $result As returned by record().
     * @return void
     */
    private function audit(NormalizedAlertInterface $alert, array $result): void
    {
        $messages = [
            Outcome::OPENED => 'Alert opened: %s',
            Outcome::CLOSED => 'Alert closed: %s',
            Outcome::CLOSED_WITHOUT_OPEN => 'Alert received already closed, its opening was never received: %s',
            Outcome::LATE_OPEN => 'Opening received after the alert was already closed: %s',
        ];
        $format = $messages[$result['outcome']] ?? null;
        if ($format === null && $result['new_subjects'] > 0) {
            $format = 'Alert updated with new subjects: %s';
        }
        if ($format === null) {
            return;
        }
        $this->auditLogger->log(
            'alert.' . $result['outcome'],
            sprintf($format, $alert->getTitle() ?? $alert->getExternalId()),
            AuditLogger::ENTITY_ALERT,
            $result['alert_id'],
            [
                'source' => $alert->getSourceCode(),
                'external_id' => $alert->getExternalId(),
                'priority' => $alert->getSourcePriority(),
                'new_subjects' => $result['new_subjects'],
            ]
        );
    }
}

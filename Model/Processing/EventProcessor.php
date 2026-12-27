<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Processing;

use MageLion\AiSentinel\Exception\InvalidPayloadException;
use MageLion\AiSentinel\Model\Audit\AuditLogger;
use MageLion\AiSentinel\Model\Source\Pool;
use MageLion\AiSentinel\Model\Storage\EventStorage;
use Magento\Framework\Serialize\Serializer\Json;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Turns one stored event into alert state: claim it, normalize it with its source, record it, and
 * then run the alert's follow-up (analysis and notification).
 * Safe to call for the same event from several places (queue consumer, rescue cron, CLI): only the
 * caller that claims it processes it.
 *
 * Never throws: a failure is stored in the event row and retried by the rescue cron, up to
 * MAX_ATTEMPTS. An event whose payload cannot be normalized is rejected at once (retrying the same
 * bytes cannot succeed).
 */
class EventProcessor
{
    public const MAX_ATTEMPTS = 3;

    /**
     * @param EventStorage $eventStorage
     * @param Pool $sourcePool
     * @param AlertRecorder $alertRecorder
     * @param AlertFollowUp $alertFollowUp
     * @param AuditLogger $auditLogger
     * @param Json $json
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly EventStorage $eventStorage,
        private readonly Pool $sourcePool,
        private readonly AlertRecorder $alertRecorder,
        private readonly AlertFollowUp $alertFollowUp,
        private readonly AuditLogger $auditLogger,
        private readonly Json $json,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Processes a stored event into an alert and runs its follow-up.
     *
     * @param int $eventId
     * @return string|null Outcome, or null if the event was not processed now (already claimed,
     *     missing, or failed and left for a retry).
     */
    public function process(int $eventId): ?string
    {
        if (!$this->eventStorage->claim($eventId)) {
            return null;
        }
        $event = $this->eventStorage->load($eventId);
        if ($event === null) {
            return null;
        }

        try {
            $source = $this->sourcePool->get((string)$event['source_code']);
            if ($source === null) {
                throw new InvalidPayloadException(__('Source "%1" is not registered anymore.', $event['source_code']));
            }
            $payload = $this->decode((string)$event['payload']);
            $result = $this->alertRecorder->record($source->normalize($payload), $eventId);
            $this->eventStorage->markProcessed($eventId, $result['outcome'], $result['alert_id']);
        } catch (InvalidPayloadException $exception) {
            $this->reject($eventId, $exception);
            return Outcome::REJECTED;
        } catch (Throwable $exception) {
            $this->handleError($eventId, $exception);
            return null;
        }

        // The event is done whatever happens next: a failed follow-up is retried on the alert itself.
        $this->alertFollowUp->run($result['alert_id']);
        return $result['outcome'];
    }
    /**
     * Marks an event as rejected, logging and auditing it.
     *
     * @param int $eventId
     * @param InvalidPayloadException $exception
     * @return void
     */
    private function reject(int $eventId, InvalidPayloadException $exception): void
    {
        $this->eventStorage->markRejected($eventId, $exception->getMessage());
        $this->logger->warning(sprintf('Event %d rejected: %s', $eventId, $exception->getMessage()));
        $this->auditLogger->log(
            'event.rejected',
            sprintf('Event %d rejected: %s', $eventId, $exception->getMessage()),
            AuditLogger::ENTITY_EVENT,
            $eventId
        );
    }

    /**
     * Stores and logs a processing error, auditing it when it is not retried anymore.
     *
     * @param int $eventId
     * @param Throwable $exception
     * @return void
     */
    private function handleError(int $eventId, Throwable $exception): void
    {
        $failed = $this->eventStorage->markError($eventId, $exception->getMessage(), self::MAX_ATTEMPTS);
        $this->logger->error(sprintf(
            'Event %d could not be processed (%s): %s',
            $eventId,
            $failed ? 'giving up' : 'will retry',
            $exception->getMessage()
        ), ['exception' => $exception]);
        if ($failed) {
            $this->auditLogger->log(
                'event.failed',
                sprintf(
                    'Event %d failed %d times, not retried anymore: %s',
                    $eventId,
                    self::MAX_ATTEMPTS,
                    $exception->getMessage()
                ),
                AuditLogger::ENTITY_EVENT,
                $eventId
            );
        }
    }

    /**
     * Decodes the stored JSON payload of an event.
     *
     * @param string $payload
     * @return array
     * @throws InvalidPayloadException
     */
    private function decode(string $payload): array
    {
        try {
            $decoded = $this->json->unserialize($payload);
        } catch (Throwable) {
            $decoded = null;
        }
        if (!is_array($decoded)) {
            throw new InvalidPayloadException(__('The stored payload is not a JSON object.'));
        }
        return $decoded;
    }
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Ingestion;

use MageLion\AiSentinel\Api\InboundSourceInterface;
use MageLion\AiSentinel\Exception\InvalidPayloadException;
use MageLion\AiSentinel\Exception\PayloadTooLargeException;
use MageLion\AiSentinel\Exception\RateLimitExceededException;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Queue\EventConsumer;
use MageLion\AiSentinel\Model\Storage\EventStorage;
use Magento\Framework\MessageQueue\PublisherInterface;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Stores a delivery and hands it to the queue. Deliberately does nothing else: the webhook has to
 * answer fast (sources time out and retry), and nothing here calls an external service.
 *
 * Shared by the webhook controller and the replay CLI, so both store exactly the same way.
 * Authentication is NOT done here: it is the caller's job (the CLI is trusted, the webhook is not).
 */
class EventIngestor
{
    private const RATE_LIMIT_WINDOW_SECONDS = 60;

    /**
     * @param Config $config
     * @param EventStorage $eventStorage
     * @param PublisherInterface $publisher
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly Config $config,
        private readonly EventStorage $eventStorage,
        private readonly PublisherInterface $publisher,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Validates a raw payload, stores it as an event and queues it for processing.
     *
     * @param InboundSourceInterface $source
     * @param string $body Raw request body.
     * @param string|null $remoteIp
     * @param string|null $userAgent
     * @param bool $enforceRateLimit
     * @return array{event_id: int, duplicate: bool}
     * @throws PayloadTooLargeException
     * @throws InvalidPayloadException
     * @throws RateLimitExceededException
     */
    public function ingest(
        InboundSourceInterface $source,
        string $body,
        ?string $remoteIp,
        ?string $userAgent,
        bool $enforceRateLimit = true
    ): array {
        $maxBytes = $this->config->getSourceMaxPayloadBytes($source->getCode());
        if (strlen($body) > $maxBytes) {
            throw new PayloadTooLargeException(__('The payload exceeds %1 bytes.', $maxBytes));
        }
        // Only the shape is checked here; the content is the source's job, later, in the consumer.
        $decoded = json_decode($body, true);
        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new InvalidPayloadException(__('The payload must be a JSON object.'));
        }
        if ($enforceRateLimit && $this->isRateLimited($source->getCode())) {
            throw new RateLimitExceededException(__('Too many events received in the last minute.'));
        }

        $result = $this->eventStorage->store($source->getCode(), $body, $remoteIp, $userAgent);
        if (!$result['duplicate']) {
            $this->publish($result['event_id']);
        }
        return $result;
    }

    /**
     * Per source: a flood on one source's secret must not make the others' deliveries fail.
     *
     * @param string $sourceCode
     * @return bool
     */
    private function isRateLimited(string $sourceCode): bool
    {
        $maxPerMinute = $this->config->getMaxEventsPerMinute();
        return $maxPerMinute > 0
            && $this->eventStorage->countReceivedSince(self::RATE_LIMIT_WINDOW_SECONDS, $sourceCode) >= $maxPerMinute;
    }

    /**
     * A failed publish is not an error for the sender.
     *
     * The event is already stored and the rescue cron will process it.
     *
     * @param int $eventId
     * @return void
     */
    private function publish(int $eventId): void
    {
        try {
            $this->publisher->publish(EventConsumer::TOPIC, (string)$eventId);
        } catch (Throwable $exception) {
            $this->logger->warning(sprintf(
                'Event %d stored but not queued, the rescue cron will process it: %s',
                $eventId,
                $exception->getMessage()
            ));
        }
    }
}

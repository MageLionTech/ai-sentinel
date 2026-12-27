<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Processing;

use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Storage\EventStorage;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Processes a just-received event right after the webhook answer has been sent to the source,
 * instead of waiting for the queue consumer (started by cron, up to a minute later). That is what
 * makes the automatic blocking react in seconds.
 *
 * The answer goes out first (fastcgi_finish_request), so the source never waits for the analysis.
 * Without PHP-FPM that function does not exist and nothing is done here: the queue processes the
 * event as usual. The queue and the rescue cron stay as the safety net, and the event claim makes
 * sure only one of them processes it.
 */
class ImmediateProcessor
{
    private const TIME_LIMIT_SECONDS = 120;

    /**
     * @var int[] Events scheduled for this request.
     */
    private array $eventIds = [];

    /**
     * @param Config $config
     * @param EventProcessor $eventProcessor
     * @param EventStorage $eventStorage
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly Config $config,
        private readonly EventProcessor $eventProcessor,
        private readonly EventStorage $eventStorage,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Schedules the event to be processed after the response, if PHP-FPM and the cap allow.
     *
     * @param int $eventId
     * @return void
     */
    public function schedule(int $eventId): void
    {
        if (!$this->config->isImmediateProcessingEnabled() || !function_exists('fastcgi_finish_request')) {
            return;
        }
        // Each inline processing holds a PHP-FPM worker for up to TIME_LIMIT_SECONDS: a burst of
        // deliveries must not starve the storefront. Beyond the cap the queue/cron take over.
        if ($this->eventStorage->countProcessingSince(self::TIME_LIMIT_SECONDS)
            >= $this->config->getMaxImmediateProcessing()
        ) {
            $this->logger->info(sprintf(
                'Event %d left to the queue: too many events are being processed inline.',
                $eventId
            ));
            return;
        }
        if ($this->eventIds === []) {
            // phpcs:ignore Magento2.Functions.DiscouragedFunction -- runs after the response is generated
            register_shutdown_function([$this, 'run']);
        }
        $this->eventIds[] = $eventId;
    }

    /**
     * Shutdown function: the response has already been generated when this runs.
     *
     * @return void
     */
    public function run(): void
    {
        // phpcs:ignore Magento2.Functions.DiscouragedFunction -- sends the answer before the analysis
        fastcgi_finish_request();
        ignore_user_abort(true);
        // phpcs:ignore Magento2.Functions.DiscouragedFunction -- the analysis may call the AI and Fastly
        set_time_limit(self::TIME_LIMIT_SECONDS);
        foreach ($this->eventIds as $eventId) {
            try {
                $this->eventProcessor->process($eventId);
            } catch (Throwable $exception) {
                // EventProcessor never throws; this only guards the shutdown phase.
                $this->logger->error(sprintf(
                    'Immediate processing of event %d failed: %s',
                    $eventId,
                    $exception->getMessage()
                ));
            }
        }
    }
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Queue;

use MageLion\AiSentinel\Model\Processing\EventProcessor;

/**
 * Queue handler: the message is only the event id, the payload is read from the database.
 */
class EventConsumer
{
    public const TOPIC = 'magelion.aisentinel.event.process';

    /**
     * @param EventProcessor $eventProcessor
     */
    public function __construct(private readonly EventProcessor $eventProcessor)
    {
    }

    /**
     * Processes the event whose id was received from the queue.
     *
     * @param string $eventId
     * @return void
     */
    public function process(string $eventId): void
    {
        if (ctype_digit($eventId)) {
            $this->eventProcessor->process((int)$eventId);
        }
    }
}

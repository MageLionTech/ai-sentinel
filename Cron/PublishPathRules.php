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
use MageLion\AiSentinel\Model\PathRule\PathRulePublisher;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Republishes the path rules when what is live in the backend differs from the module's rules.
 */
class PublishPathRules
{
    /**
     * @param Config $config
     * @param PathRulePublisher $publisher
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly Config $config,
        private readonly PathRulePublisher $publisher,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Publishes the path rules if needed.
     *
     * @return void
     */
    public function execute(): void
    {
        if (!$this->config->isEnabled()) {
            return;
        }
        try {
            $this->publisher->publish(false, AuditLogger::ACTOR_CRON);
        } catch (Throwable $exception) {
            $this->logger->error(
                'Path rules publication failed: ' . $exception->getMessage(),
                ['exception' => $exception]
            );
        }
    }
}

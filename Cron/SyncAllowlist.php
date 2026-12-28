<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Cron;

use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Allowlist\AllowlistManager;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Removes the expired allowlist entries and keeps the backend allowlist in line with the module.
 */
class SyncAllowlist
{
    /**
     * @param Config $config
     * @param AllowlistManager $allowlistManager
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly Config $config,
        private readonly AllowlistManager $allowlistManager,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Expires and synchronizes the allowlist.
     *
     * @return void
     */
    public function execute(): void
    {
        if (!$this->config->isEnabled()) {
            return;
        }
        try {
            $this->allowlistManager->expireDue();
            $summary = $this->allowlistManager->sync();
        } catch (Throwable $exception) {
            $this->logger->error(
                'Allowlist synchronization failed: ' . $exception->getMessage(),
                ['exception' => $exception]
            );
            return;
        }
        if ($summary['added'] + $summary['removed'] + $summary['failed'] > 0) {
            $this->logger->warning(sprintf(
                'Allowlist synchronization: %d entries published, %d leftover entries removed, %d failed.',
                $summary['added'],
                $summary['removed'],
                $summary['failed']
            ));
        }
    }
}

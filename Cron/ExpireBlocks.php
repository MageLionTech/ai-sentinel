<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Cron;

use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Mitigation\BlockManager;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Removes from the block backend the blocks whose TTL is over. Like every cron of the module it stops when the
 * module is disabled: active blocks then stay in the backend until someone reviews them (documented).
 */
class ExpireBlocks
{
    /**
     * @param Config $config
     * @param BlockManager $blockManager
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly Config $config,
        private readonly BlockManager $blockManager,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Removes expired blocks from the block backend while the module is enabled.
     *
     * @return void
     */
    public function execute(): void
    {
        if (!$this->config->isEnabled()) {
            return;
        }
        try {
            $expired = $this->blockManager->expireDue();
        } catch (Throwable $exception) {
            $this->logger->error('Block expiry failed: ' . $exception->getMessage(), ['exception' => $exception]);
            return;
        }
        if ($expired > 0) {
            $this->logger->info(sprintf('%d block(s) expired and removed from the block backend.', $expired));
        }
    }
}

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
 * Keeps the module's record of blocks in line with the entries it owns in each block backend.
 */
class ReconcileBlocks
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
     * Reconciles the stored blocks with the block backend and logs any mismatch.
     *
     * @return void
     */
    public function execute(): void
    {
        if (!$this->config->isEnabled()) {
            return;
        }
        try {
            $summary = $this->blockManager->reconcile();
        } catch (Throwable $exception) {
            $this->logger->error(
                'Block reconciliation failed: ' . $exception->getMessage(),
                ['exception' => $exception]
            );
            return;
        }
        if ($summary['closed'] + $summary['removed'] + $summary['unknown'] > 0) {
            $this->logger->warning(sprintf(
                'Block reconciliation: %d entries checked, %d blocks closed (entry removed in the backend),'
                . ' %d leftover entries removed, %d unknown entries left untouched.',
                $summary['checked'],
                $summary['closed'],
                $summary['removed'],
                $summary['unknown']
            ));
        }
    }
}

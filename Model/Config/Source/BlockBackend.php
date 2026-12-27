<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Config\Source;

use MageLion\AiSentinel\Model\Mitigation\Backend\BlockBackendPool;
use Magento\Framework\Data\OptionSourceInterface;

/**
 * Block backends registered in the BlockBackendPool (other modules can add theirs in di.xml).
 */
class BlockBackend implements OptionSourceInterface
{
    /**
     * @param BlockBackendPool $pool
     */
    public function __construct(private readonly BlockBackendPool $pool)
    {
    }

    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        $options = [];
        foreach ($this->pool->getOptions() as $code => $label) {
            $options[] = ['value' => $code, 'label' => $label];
        }
        return $options;
    }
}

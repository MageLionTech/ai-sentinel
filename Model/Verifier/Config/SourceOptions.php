<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Verifier\Config;

use MageLion\AiSentinel\Model\Source\Pool;
use Magento\Framework\Data\OptionSourceInterface;

/**
 * Registered inbound sources, to choose which alerts a log verifier checks.
 */
class SourceOptions implements OptionSourceInterface
{
    /**
     * @param Pool $pool
     */
    public function __construct(private readonly Pool $pool)
    {
    }

    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        $options = [];
        foreach ($this->pool->getAll() as $code => $source) {
            $options[] = ['value' => $code, 'label' => $source->getLabel()];
        }
        return $options;
    }
}

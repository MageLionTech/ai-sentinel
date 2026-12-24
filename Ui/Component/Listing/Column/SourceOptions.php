<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Ui\Component\Listing\Column;

use MageLion\AiSentinel\Model\Source\Pool;
use Magento\Framework\Data\OptionSourceInterface;

/**
 * Registered inbound sources.
 */
class SourceOptions implements OptionSourceInterface
{
    /**
     * @param Pool $sourcePool
     */
    public function __construct(private readonly Pool $sourcePool)
    {
    }

    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        $options = [];
        foreach ($this->sourcePool->getAll() as $code => $source) {
            $options[] = ['value' => $code, 'label' => $source->getLabel()];
        }
        return $options;
    }
}

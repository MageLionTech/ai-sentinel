<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;

/**
 * Automatic blocking mode.
 */
class AutoBlockMode implements OptionSourceInterface
{
    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => 'dry_run', 'label' => __('Dry run (record only)')],
            ['value' => 'live', 'label' => __('Live (block in the block backend)')],
        ];
    }
}

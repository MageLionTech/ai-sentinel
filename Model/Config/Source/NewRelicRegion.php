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
 * New Relic data center of the account.
 */
class NewRelicRegion implements OptionSourceInterface
{
    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => 'us', 'label' => __('US')],
            ['value' => 'eu', 'label' => __('EU')],
        ];
    }
}

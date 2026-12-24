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
 * Where the Fastly credentials for blocking come from.
 */
class FastlyCredentials implements OptionSourceInterface
{
    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => 'module', 'label' => __('Fastly_Cdn module configuration')],
            ['value' => 'own', 'label' => __('Specific to AI Sentinel')],
        ];
    }
}

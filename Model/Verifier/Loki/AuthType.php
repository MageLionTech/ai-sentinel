<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Verifier\Loki;

use Magento\Framework\Data\OptionSourceInterface;

/**
 * How the Loki verification authenticates.
 */
class AuthType implements OptionSourceInterface
{
    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => LokiConfig::AUTH_NONE, 'label' => __('None')],
            ['value' => LokiConfig::AUTH_BASIC, 'label' => __('Basic (user and password)')],
            ['value' => LokiConfig::AUTH_BEARER, 'label' => __('Bearer token')],
        ];
    }
}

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
 * How much of each IP address is sent to the AI provider (IPs are personal data).
 */
class IpDisclosure implements OptionSourceInterface
{
    public const FULL = 'full';
    public const PREFIX = 'prefix';
    public const NONE = 'none';

    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => self::PREFIX, 'label' => __('Network prefix only (/24 for IPv4, /48 for IPv6)')],
            ['value' => self::FULL, 'label' => __('Full IP address')],
            ['value' => self::NONE, 'label' => __('Nothing (replaced by a reference)')],
        ];
    }
}

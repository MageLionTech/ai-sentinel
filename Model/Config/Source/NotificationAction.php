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
 * What to do when an alert reaches a severity level. Later phases add the blocking actions.
 */
class NotificationAction implements OptionSourceInterface
{
    public const NONE = 'none';
    public const DIGEST = 'digest';
    public const EMAIL = 'email';

    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => self::NONE, 'label' => __('Only record it')],
            ['value' => self::DIGEST, 'label' => __('Include it in the digest email')],
            ['value' => self::EMAIL, 'label' => __('Send an email right away')],
        ];
    }
}

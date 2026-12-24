<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Ui\Component\Listing\Column;

use MageLion\AiSentinel\Api\Data\NormalizedAlertInterface;
use Magento\Framework\Data\OptionSourceInterface;

/**
 * Alert states.
 */
class AlertStateOptions implements OptionSourceInterface
{
    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => NormalizedAlertInterface::STATE_OPEN, 'label' => __('Ongoing')],
            ['value' => NormalizedAlertInterface::STATE_CLOSED, 'label' => __('Closed')],
        ];
    }
}

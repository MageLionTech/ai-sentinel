<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Ui\Component\Listing\Column;

use MageLion\AiSentinel\Model\Processing\Outcome;
use Magento\Framework\Data\OptionSourceInterface;

/**
 * Event processing outcomes.
 */
class OutcomeOptions implements OptionSourceInterface
{
    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => Outcome::OPENED, 'label' => __('Opened')],
            ['value' => Outcome::UPDATED, 'label' => __('Updated')],
            ['value' => Outcome::CLOSED, 'label' => __('Closed')],
            ['value' => Outcome::CLOSED_WITHOUT_OPEN, 'label' => __('Closed without opening')],
            ['value' => Outcome::LATE_OPEN, 'label' => __('Opening after close')],
            ['value' => Outcome::REPEATED_CLOSE, 'label' => __('Repeated close')],
            ['value' => Outcome::REJECTED, 'label' => __('Rejected')],
        ];
    }
}

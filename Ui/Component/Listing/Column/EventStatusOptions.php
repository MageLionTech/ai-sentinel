<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Ui\Component\Listing\Column;

use MageLion\AiSentinel\Model\Storage\EventStorage;
use Magento\Framework\Data\OptionSourceInterface;

/**
 * Received event statuses.
 */
class EventStatusOptions implements OptionSourceInterface
{
    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => EventStorage::STATUS_RECEIVED, 'label' => __('Received')],
            ['value' => EventStorage::STATUS_PROCESSING, 'label' => __('Processing')],
            ['value' => EventStorage::STATUS_PROCESSED, 'label' => __('Processed')],
            ['value' => EventStorage::STATUS_REJECTED, 'label' => __('Rejected')],
            ['value' => EventStorage::STATUS_FAILED, 'label' => __('Failed')],
        ];
    }
}

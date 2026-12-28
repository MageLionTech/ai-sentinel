<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Ui\Component\Listing\Column;

use MageLion\AiSentinel\Model\Storage\AllowlistStorage;
use Magento\Framework\Data\OptionSourceInterface;

/**
 * Publication status of allowlist entries.
 */
class AllowlistSyncOptions implements OptionSourceInterface
{
    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => AllowlistStorage::SYNC_SYNCED, 'label' => __('Published')],
            ['value' => AllowlistStorage::SYNC_PENDING, 'label' => __('Pending')],
            ['value' => AllowlistStorage::SYNC_FAILED, 'label' => __('Failed')],
            ['value' => AllowlistStorage::SYNC_LOCAL, 'label' => __('Module only')],
        ];
    }
}

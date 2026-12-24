<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Ui\Component\Listing\Column;

use MageLion\AiSentinel\Model\Storage\MitigationStorage;
use Magento\Framework\Data\OptionSourceInterface;

/**
 * Edge block statuses.
 */
class BlockStatusOptions implements OptionSourceInterface
{
    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => MitigationStorage::STATUS_ACTIVE, 'label' => __('Active')],
            ['value' => MitigationStorage::STATUS_PENDING, 'label' => __('Being applied')],
            ['value' => MitigationStorage::STATUS_EXPIRED, 'label' => __('Expired')],
            ['value' => MitigationStorage::STATUS_REVOKED, 'label' => __('Revoked')],
            ['value' => MitigationStorage::STATUS_FAILED, 'label' => __('Failed')],
            ['value' => MitigationStorage::STATUS_DRY_RUN, 'label' => __('Simulated (dry run)')],
        ];
    }
}

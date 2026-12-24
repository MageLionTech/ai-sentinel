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
 * Where an edge block lives.
 */
class BlockTargetOptions implements OptionSourceInterface
{
    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => MitigationStorage::TARGET_FASTLY_ACL, 'label' => __('IP address (Fastly ACL)')],
            ['value' => MitigationStorage::TARGET_FASTLY_DICT, 'label' => __('Rule (Fastly dictionary)')],
        ];
    }
}

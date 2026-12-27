<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Ui\Component\Listing\Column;

use MageLion\AiSentinel\Model\Mitigation\Backend\BlockBackendPool;
use Magento\Framework\Data\OptionSourceInterface;

/**
 * Where an edge block lives: the address or rules list of each registered block backend.
 */
class BlockTargetOptions implements OptionSourceInterface
{
    /**
     * @param BlockBackendPool $backendPool
     */
    public function __construct(private readonly BlockBackendPool $backendPool)
    {
    }

    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        $options = [];
        foreach ($this->backendPool->getAll() as $backend) {
            $options[] = ['value' => $backend->getIpTarget(), 'label' => __('IP address (%1)', $backend->getLabel())];
            if ($backend->getRuleTarget() !== null) {
                $options[] = ['value' => $backend->getRuleTarget(), 'label' => __('Rule (%1)', $backend->getLabel())];
            }
        }
        return $options;
    }
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Config\Source;

use MageLion\AiSentinel\Model\Mitigation\PlaybookPool;
use Magento\Framework\Data\OptionSourceInterface;

/**
 * Platforms with a mitigation playbook (the registered playbooks, so an extension can add one).
 */
class EdgePlatform implements OptionSourceInterface
{
    /**
     * @param PlaybookPool $playbookPool
     */
    public function __construct(private readonly PlaybookPool $playbookPool)
    {
    }

    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        $options = [];
        foreach ($this->playbookPool->getAll() as $code => $playbook) {
            $options[] = ['value' => $code, 'label' => $playbook->getLabel()];
        }
        return $options;
    }
}

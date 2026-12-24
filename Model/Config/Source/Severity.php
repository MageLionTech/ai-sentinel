<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Config\Source;

use MageLion\AiSentinel\Model\Analysis\Severity as SeverityLevel;
use Magento\Framework\Data\OptionSourceInterface;

/**
 * Severity levels, lowest first. Also used by the alert grid column.
 */
class Severity implements OptionSourceInterface
{
    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        $options = [];
        foreach (array_keys(SeverityLevel::getCodes()) as $level) {
            $options[] = ['value' => $level, 'label' => SeverityLevel::getLabel($level)];
        }
        return $options;
    }
}

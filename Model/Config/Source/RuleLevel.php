<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Config\Source;

use MageLion\AiSentinel\Model\Analysis\Severity as SeverityLevel;

/**
 * Level a rule raises its matches to, or "Disabled".
 */
class RuleLevel extends Severity
{
    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return array_merge(
            [['value' => SeverityLevel::DISABLED, 'label' => __('Disabled')]],
            parent::toOptionArray()
        );
    }
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Ui\Component\Listing\Column;

use MageLion\AiSentinel\Model\Storage\PathRuleStorage;
use Magento\Framework\Data\OptionSourceInterface;

/**
 * Match types of path rules.
 */
class PathRuleMatchOptions implements OptionSourceInterface
{
    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => PathRuleStorage::MATCH_EXACT, 'label' => __('Exact path')],
            ['value' => PathRuleStorage::MATCH_PREFIX, 'label' => __('Starts with')],
            ['value' => PathRuleStorage::MATCH_REGEX, 'label' => __('Regular expression')],
        ];
    }
}

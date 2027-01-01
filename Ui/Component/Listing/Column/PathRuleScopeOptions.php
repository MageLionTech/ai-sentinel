<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Ui\Component\Listing\Column;

use Magento\Framework\Data\OptionSourceInterface;

/**
 * Who a path rule blocks (the "allowlist_exempt" column).
 */
class PathRuleScopeOptions implements OptionSourceInterface
{
    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => '1', 'label' => __('Everyone except the allowlist')],
            ['value' => '0', 'label' => __('Everyone')],
        ];
    }
}

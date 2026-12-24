<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\AutoBlock;

/**
 * Labels of the automatic blocking decision of a subject.
 */
class AutoBlockStatus
{
    /**
     * @param string|null $status One of the AutoBlocker::STATUS_* constants.
     * @return string Translated label.
     */
    public static function getLabel(?string $status): string
    {
        return (string)match ($status) {
            AutoBlocker::STATUS_BLOCKED => __('Blocked automatically'),
            AutoBlocker::STATUS_DRY_RUN => __('Would have been blocked (dry run)'),
            AutoBlocker::STATUS_ALREADY_BLOCKED => __('Already blocked'),
            AutoBlocker::STATUS_SKIPPED => __('Not blocked automatically'),
            default => '-',
        };
    }
}

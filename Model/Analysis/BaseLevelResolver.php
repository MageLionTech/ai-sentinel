<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Analysis;

use MageLion\AiSentinel\Helper\Config;

/**
 * Starting severity of an alert, before any rule: the configured level for the priority the source
 * reported, unless a condition override matches its condition name (overrides replace the priority
 * level, up or down: a noisy condition can be lowered even if the source marks it critical).
 */
class BaseLevelResolver
{
    public const REASON_CONDITION = 'condition';
    public const REASON_PRIORITY = 'priority';

    /**
     * @param Config $config
     */
    public function __construct(private readonly Config $config)
    {
    }

    /**
     * Resolves the base severity level from the condition overrides or the source priority.
     *
     * @param string|null $sourcePriority e.g. "CRITICAL".
     * @param string|null $conditionName
     * @return array{level: int, reason: string, value: string} "value" is the matched override text
     *     or the priority.
     */
    public function resolve(?string $sourcePriority, ?string $conditionName): array
    {
        if ($conditionName !== null && $conditionName !== '') {
            foreach ($this->config->getConditionLevels() as $text => $level) {
                if (mb_stripos($conditionName, (string)$text) !== false) {
                    return ['level' => $level, 'reason' => self::REASON_CONDITION, 'value' => (string)$text];
                }
            }
        }
        return [
            'level' => $this->config->getPriorityLevel($sourcePriority),
            'reason' => self::REASON_PRIORITY,
            'value' => $sourcePriority ?? '',
        ];
    }
}

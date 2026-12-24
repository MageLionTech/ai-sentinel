<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Analysis;

/**
 * Severity levels, stored as integers so they sort and compare naturally ("at least medium").
 * The action taken for each level (nothing, digest, email...) is configuration, never hardcoded.
 */
class Severity
{
    public const INFO = 0;
    public const LOW = 1;
    public const MEDIUM = 2;
    public const HIGH = 3;
    public const CRITICAL = 4;

    /**
     * Used by rule settings: a rule at this "level" is switched off.
     */
    public const DISABLED = -1;

    private const CODES = [
        self::INFO => 'info',
        self::LOW => 'low',
        self::MEDIUM => 'medium',
        self::HIGH => 'high',
        self::CRITICAL => 'critical',
    ];

    /**
     * @return array<int, string> Level => code.
     */
    public static function getCodes(): array
    {
        return self::CODES;
    }

    /**
     * @param int $level
     * @return bool
     */
    public static function isValid(int $level): bool
    {
        return isset(self::CODES[$level]);
    }

    /**
     * @param int $level
     * @return string e.g. "high"; "unknown" for an invalid level.
     */
    public static function getCode(int $level): string
    {
        return self::CODES[$level] ?? 'unknown';
    }

    /**
     * @param string $code e.g. "High" or "high".
     * @return int|null
     */
    public static function fromCode(string $code): ?int
    {
        $level = array_search(strtolower(trim($code)), self::CODES, true);
        return $level === false ? null : $level;
    }

    /**
     * @param int $level
     * @return string Translated label.
     */
    public static function getLabel(int $level): string
    {
        $labels = [
            self::INFO => __('Info'),
            self::LOW => __('Low'),
            self::MEDIUM => __('Medium'),
            self::HIGH => __('High'),
            self::CRITICAL => __('Critical'),
        ];
        return isset($labels[$level]) ? (string)$labels[$level] : (string)__('Unknown');
    }
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Payload;

/**
 * Bounds untrusted, source-provided structures before they are stored as context or, later, handed
 * to an analyzer: limited depth, items per list and string length, no control characters. The raw
 * body is kept untouched in the event table; this only shapes the copy the rest of the pipeline uses.
 */
class Sanitizer
{
    public const MAX_DEPTH = 4;
    public const MAX_ITEMS = 50;
    public const MAX_STRING_LENGTH = 1024;
    private const MAX_KEY_LENGTH = 64;

    /**
     * Recursively bounds a value in depth, list size and string length.
     *
     * @param mixed $value
     * @param int $depth
     * @return mixed Scalar, null or array; anything else becomes null.
     */
    public function sanitize(mixed $value, int $depth = 0): mixed
    {
        if (is_string($value)) {
            return $this->sanitizeString($value, self::MAX_STRING_LENGTH);
        }
        if ($value === null || is_bool($value) || is_int($value) || is_float($value)) {
            return $value;
        }
        if (!is_array($value) || $depth >= self::MAX_DEPTH) {
            return null;
        }
        $result = [];
        $count = 0;
        foreach ($value as $key => $item) {
            if (++$count > self::MAX_ITEMS) {
                break;
            }
            $cleanKey = is_int($key) ? $key : $this->sanitizeString((string)$key, self::MAX_KEY_LENGTH);
            $result[$cleanKey] = $this->sanitize($item, $depth + 1);
        }
        return $result;
    }

    /**
     * Cleans a string to valid UTF-8 without control characters and truncates it.
     *
     * @param string $value
     * @param int $maxLength
     * @return string Valid UTF-8, no control characters, at most $maxLength characters.
     */
    public function sanitizeString(string $value, int $maxLength): string
    {
        $value = mb_convert_encoding($value, 'UTF-8', 'UTF-8');
        $value = (string)preg_replace('/[\x00-\x1F\x7F]/u', ' ', $value);
        return mb_substr(trim($value), 0, $maxLength);
    }
}

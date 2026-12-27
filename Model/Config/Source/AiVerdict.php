<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;

// phpcs:disable Magento2.Functions.StaticFunction -- pure helpers of a value object, never intercepted
/**
 * Verdicts the AI analysis can return.
 */
class AiVerdict implements OptionSourceInterface
{
    public const MALICIOUS = 'malicious';
    public const SUSPICIOUS = 'suspicious';
    public const LEGITIMATE = 'legitimate';
    public const UNKNOWN = 'unknown';

    /**
     * Most serious first: the alert verdict is the most serious of its subjects.
     */
    public const SERIOUSNESS = [self::MALICIOUS, self::SUSPICIOUS, self::UNKNOWN, self::LEGITIMATE];

    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => self::MALICIOUS, 'label' => __('Malicious')],
            ['value' => self::SUSPICIOUS, 'label' => __('Suspicious')],
            ['value' => self::LEGITIMATE, 'label' => __('Legitimate')],
            ['value' => self::UNKNOWN, 'label' => __('Unknown')],
        ];
    }

    /**
     * Returns the translated label of a verdict, "Not analysed" when unknown or null.
     *
     * @param string|null $verdict
     * @return string Translated label.
     */
    public static function getLabel(?string $verdict): string
    {
        return (string)match ($verdict) {
            self::MALICIOUS => __('Malicious'),
            self::SUSPICIOUS => __('Suspicious'),
            self::LEGITIMATE => __('Legitimate'),
            self::UNKNOWN => __('Unknown'),
            default => __('Not analysed'),
        };
    }
}

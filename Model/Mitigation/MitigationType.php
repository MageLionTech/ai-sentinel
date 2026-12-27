<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation;

// phpcs:disable Magento2.Functions.StaticFunction -- pure helpers of a value object, never intercepted
/**
 * Kinds of mitigation the guide can explain. The AI (or the rules, without AI) picks one per
 * subject; the platform playbook turns it into concrete steps.
 */
class MitigationType
{
    public const BLOCK_IP = 'block_ip';
    public const BLOCK_USER_AGENT = 'block_user_agent';
    public const BLOCK_PATH = 'block_path';
    public const RATE_LIMIT = 'rate_limit';
    public const MONITOR = 'monitor';
    public const NONE = 'none';

    public const ALL = [
        self::BLOCK_IP,
        self::BLOCK_USER_AGENT,
        self::BLOCK_PATH,
        self::RATE_LIMIT,
        self::MONITOR,
        self::NONE,
    ];

    /**
     * Types that need steps (the others are only a sentence).
     */
    public const ACTIONABLE = [self::BLOCK_IP, self::BLOCK_USER_AGENT, self::BLOCK_PATH, self::RATE_LIMIT];

    /**
     * Returns the translated label of a mitigation kind.
     *
     * @param string $type
     * @return string Translated label.
     */
    public static function getLabel(string $type): string
    {
        return (string)match ($type) {
            self::BLOCK_IP => __('Block the IP address'),
            self::BLOCK_USER_AGENT => __('Block the user agent'),
            self::BLOCK_PATH => __('Block the requested paths'),
            self::RATE_LIMIT => __('Limit the request rate'),
            self::MONITOR => __('Keep monitoring, no block'),
            default => __('No action needed'),
        };
    }
}

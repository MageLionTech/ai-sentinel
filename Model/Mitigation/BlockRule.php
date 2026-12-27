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
 * Kinds of non-IP block rules kept in the Fastly rules dictionary, and how their keys are built.
 * The block rules VCL snippet (docs/fastly/magelion_block_rules.vcl) looks the request up with exactly these keys:
 *  - "uatoken:<token>": the bot name, whatever its version and address (first product token of the
 *    lowercase user agent, or the one after "compatible;");
 *  - "ua:<user agent>": the whole lowercase user agent ("ua:" alone = no user agent);
 *  - "ja3:<md5>", "ja4:<fingerprint>": TLS fingerprints;
 *  - "path:<path>": an exact request path (case-sensitive, without query string).
 */
class BlockRule
{
    public const USER_AGENT_TOKEN = 'uatoken';
    public const USER_AGENT = 'ua';
    public const JA3 = 'ja3';
    public const JA4 = 'ja4';
    public const PATH = 'path';

    public const KINDS = [self::USER_AGENT_TOKEN, self::USER_AGENT, self::JA3, self::JA4, self::PATH];

    /**
     * Tokens that are part of every browser user agent: blocking them would block everyone.
     */
    public const NEVER_BLOCK_TOKENS = [
        'mozilla', 'opera', 'msie', 'applewebkit', 'gecko', 'khtml', 'chrome', 'safari', 'firefox', 'edge',
        'windows', 'linux', 'android', 'iphone', 'ipad', 'macintosh', 'dalvik',
    ];

    public const TOKEN_PATTERN = '/^[a-z0-9][a-z0-9._-]{2,63}$/';

    /**
     * Same expressions as the VCL snippet, applied to the lowercase user agent.
     */
    private const FIRST_TOKEN_PATTERN = '#^([^/ ;()]+)#';
    private const COMPATIBLE_TOKEN_PATTERN = '#compatible; ?([^/;)]+)#';

    /**
     * Returns the user agent tokens the VCL snippet would look up.
     *
     * @param string $userAgent
     * @return string[] Tokens the snippet would look up for this user agent: the "compatible;" one
     *     first (that is the bot name in "Mozilla/5.0 (compatible; GPTBot/1.1...)"), then the first one.
     */
    public static function tokensOf(string $userAgent): array
    {
        $userAgent = strtolower(trim($userAgent));
        $tokens = [];
        if (preg_match(self::COMPATIBLE_TOKEN_PATTERN, $userAgent, $matches)) {
            $tokens[] = trim($matches[1]);
        }
        if (preg_match(self::FIRST_TOKEN_PATTERN, $userAgent, $matches)) {
            $tokens[] = trim($matches[1]);
        }
        return array_values(array_unique(array_filter($tokens)));
    }

    /**
     * Suggests the bot name worth blocking for a user agent.
     *
     * @param string $userAgent
     * @return string|null The bot name worth blocking for this user agent, if it has a usable one.
     */
    public static function suggestToken(string $userAgent): ?string
    {
        foreach (self::tokensOf($userAgent) as $token) {
            if (preg_match(self::TOKEN_PATTERN, $token) && !in_array($token, self::NEVER_BLOCK_TOKENS, true)) {
                return $token;
            }
        }
        return null;
    }

    /**
     * Returns the translated label of a rule kind.
     *
     * @param string $kind
     * @return string Translated label.
     */
    public static function getLabel(string $kind): string
    {
        return (string)match ($kind) {
            self::USER_AGENT_TOKEN => __('Bot name in the user agent (any version)'),
            self::USER_AGENT => __('Exact user agent'),
            self::JA3 => __('TLS fingerprint (JA3)'),
            self::JA4 => __('TLS fingerprint (JA4)'),
            self::PATH => __('Exact path'),
            default => $kind,
        };
    }
}

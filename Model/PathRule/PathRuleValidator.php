<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\PathRule;

use MageLion\AiSentinel\Api\PathRuleBackendInterface;
use MageLion\AiSentinel\Model\Storage\PathRuleStorage;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\Exception\LocalizedException;
use Throwable;

/**
 * Validates path rules and refuses those that would block the store itself (home, checkout, API, assets...).
 */
class PathRuleValidator
{
    public const MAX_PATTERN_LENGTH = 1024;

    /**
     * Paths a rule must never block: a rule matching any of them is refused.
     */
    private const VITAL_PATHS = [
        '/',
        '/index.php',
        '/checkout',
        '/checkout/cart',
        '/checkout/onepage/success',
        '/customer/account/login',
        '/customer/section/load',
        '/catalogsearch/result',
        '/rest/V1/store/storeConfigs',
        '/rest/default/V1/carts/mine',
        '/graphql',
        '/static/version1/frontend/Magento/luma/en_US/requirejs/require.js',
        '/media/catalog/product/a/b/image.jpg',
        '/pub/static/frontend/Magento/luma/en_US/css/styles-m.css',
        '/health_check.php',
        '/robots.txt',
        '/sitemap.xml',
        '/favicon.ico',
        '/.well-known/acme-challenge/token',
        '/page_cache/block/esi',
        '/paypal/express/start',
    ];

    /**
     * @param DeploymentConfig $deploymentConfig
     */
    public function __construct(private readonly DeploymentConfig $deploymentConfig)
    {
    }

    /**
     * Normalizes and validates a rule.
     *
     * @param array $rule name, match_type, pattern, exclude_pattern, case_insensitive.
     * @param PathRuleBackendInterface|null $backend Backend that will apply it (its own limits are checked too).
     * @return array The normalized rule.
     * @throws LocalizedException
     */
    public function validate(array $rule, ?PathRuleBackendInterface $backend = null): array
    {
        $rule['name'] = trim((string)($rule['name'] ?? ''));
        $rule['pattern'] = trim((string)($rule['pattern'] ?? ''));
        $rule['exclude_pattern'] = trim((string)($rule['exclude_pattern'] ?? '')) ?: null;
        $rule['case_insensitive'] = empty($rule['case_insensitive']) ? 0 : 1;
        $type = (string)($rule['match_type'] ?? '');
        if ($rule['name'] === '') {
            throw new LocalizedException(__('The rule needs a name.'));
        }
        $types = [PathRuleStorage::MATCH_EXACT, PathRuleStorage::MATCH_PREFIX, PathRuleStorage::MATCH_REGEX];
        if (!in_array($type, $types, true)) {
            throw new LocalizedException(__('Unknown match type "%1".', $type));
        }
        if ($rule['pattern'] === '' || strlen($rule['pattern']) > self::MAX_PATTERN_LENGTH
            || strlen((string)$rule['exclude_pattern']) > self::MAX_PATTERN_LENGTH
        ) {
            throw new LocalizedException(
                __('The pattern must have between 1 and %1 characters.', self::MAX_PATTERN_LENGTH)
            );
        }
        if ($type !== PathRuleStorage::MATCH_REGEX
            && (!str_starts_with($rule['pattern'], '/') || preg_match('/[\s"\x00-\x1f\x7f]/', $rule['pattern']))
        ) {
            throw new LocalizedException(__(
                'An exact or prefix path must start with "/" and cannot contain spaces, quotes or control characters.'
            ));
        }
        if ($type === PathRuleStorage::MATCH_REGEX) {
            $this->assertRegex($rule['pattern']);
        }
        if ($rule['exclude_pattern'] !== null) {
            $this->assertRegex($rule['exclude_pattern']);
        }
        foreach ($this->getVitalPaths() as $path) {
            if ($this->matches($rule, $path)) {
                throw new LocalizedException(__(
                    'The rule would block %1, which the store needs: make it more specific or add an exclusion.',
                    $path
                ));
            }
        }
        $backend?->validatePathRule($rule);
        return $rule;
    }

    /**
     * Tells whether a rule blocks a path (same semantics as the backends).
     *
     * @param array $rule
     * @param string $path URL path, without the query string.
     * @return bool
     */
    public function matches(array $rule, string $path): bool
    {
        $insensitive = !empty($rule['case_insensitive']);
        $pattern = (string)$rule['pattern'];
        $matched = match ((string)$rule['match_type']) {
            PathRuleStorage::MATCH_EXACT => $insensitive ? strcasecmp($path, $pattern) === 0 : $path === $pattern,
            PathRuleStorage::MATCH_PREFIX => $insensitive
                ? str_starts_with(mb_strtolower($path), mb_strtolower($pattern))
                : str_starts_with($path, $pattern),
            default => $this->regexMatches($pattern, $path, $insensitive),
        };
        $exclude = trim((string)($rule['exclude_pattern'] ?? ''));
        return $matched && ($exclude === '' || !$this->regexMatches($exclude, $path, $insensitive));
    }

    /**
     * Returns the paths no rule may block.
     *
     * @return string[]
     */
    public function getVitalPaths(): array
    {
        $paths = self::VITAL_PATHS;
        try {
            $adminPath = trim((string)$this->deploymentConfig->get('backend/frontName'), '/');
        } catch (Throwable) {
            $adminPath = '';
        }
        if ($adminPath !== '') {
            $paths[] = '/' . $adminPath;
            $paths[] = '/' . $adminPath . '/admin/dashboard/';
        }
        return $paths;
    }

    /**
     * Refuses a regular expression PHP (PCRE) cannot compile.
     *
     * @param string $regex
     * @return void
     * @throws LocalizedException
     */
    private function assertRegex(string $regex): void
    {
        if (preg_match('/[\x00-\x1f\x7f]/', $regex) || $this->quietMatch("\x01" . $regex . "\x01", '') === false) {
            throw new LocalizedException(__('"%1" is not a valid regular expression.', $regex));
        }
    }

    /**
     * Matches a rule regular expression.
     *
     * @param string $regex
     * @param string $path
     * @param bool $insensitive
     * @return bool
     */
    private function regexMatches(string $regex, string $path, bool $insensitive): bool
    {
        return $this->quietMatch("\x01" . $regex . "\x01" . ($insensitive ? 'i' : ''), $path) === 1;
    }

    /**
     * Runs preg_match() without emitting the warning of an invalid pattern.
     *
     * @param string $pattern
     * @param string $subject
     * @return int|false
     */
    private function quietMatch(string $pattern, string $subject): int|false
    {
        set_error_handler(static fn(): bool => true);
        try {
            return preg_match($pattern, $subject);
        } finally {
            restore_error_handler();
        }
    }
}

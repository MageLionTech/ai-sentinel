<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation\Backend;

// phpcs:disable Magento2.Functions.StaticFunction -- pure helpers of a value object, never intercepted
/**
 * Builds the check() result shared by every block backend: a list of checks, each scoped to IP
 * blocks, rule blocks or both ("common"), and the readiness of each kind of block.
 */
class CheckResult
{
    /**
     * Returns an empty check result, not ready yet.
     *
     * @param array $extra Backend-specific keys (container ids...).
     * @return array
     */
    public static function start(array $extra = []): array
    {
        return ['ok' => false, 'rules_ok' => false, 'checked_at' => gmdate('Y-m-d H:i:s'), 'checks' => []] + $extra;
    }

    /**
     * Builds a passed check.
     *
     * @param mixed $label
     * @param mixed $detail
     * @param string $scope "common", "ip" or "rules".
     * @return array
     */
    public static function pass(mixed $label, mixed $detail, string $scope = 'common'): array
    {
        return ['label' => (string)$label, 'ok' => true, 'detail' => (string)$detail, 'scope' => $scope];
    }

    /**
     * Builds a failed check.
     *
     * @param mixed $label
     * @param mixed $detail
     * @param string $scope
     * @return array
     */
    public static function fail(mixed $label, mixed $detail, string $scope = 'common'): array
    {
        return ['label' => (string)$label, 'ok' => false, 'detail' => (string)$detail, 'scope' => $scope];
    }

    /**
     * Sets "ok" / "rules_ok" from the checks. A backend without rule blocks never gets "rules_ok".
     *
     * @param array $result
     * @param bool $supportsRules
     * @return array
     */
    public static function finish(array $result, bool $supportsRules): array
    {
        $result['ok'] = self::allPass($result['checks'], ['common', 'ip']);
        $result['rules_ok'] = $supportsRules && self::allPass($result['checks'], ['common', 'rules']);
        return $result;
    }

    /**
     * Tells whether there are checks and every check of the given scopes passed.
     *
     * @param array[] $checks
     * @param string[] $scopes
     * @return bool
     */
    private static function allPass(array $checks, array $scopes): bool
    {
        foreach ($checks as $check) {
            if (in_array($check['scope'] ?? 'common', $scopes, true) && !$check['ok']) {
                return false;
            }
        }
        return $checks !== [];
    }
}

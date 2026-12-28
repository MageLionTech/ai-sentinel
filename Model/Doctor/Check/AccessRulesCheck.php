<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Doctor\Check;

use MageLion\AiSentinel\Api\BlockBackendInterface;
use MageLion\AiSentinel\Api\EnvironmentCheckInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Allowlist\AllowlistManager;
use MageLion\AiSentinel\Model\Doctor\CheckResult;
use MageLion\AiSentinel\Model\PathRule\PathRulePublisher;
use MageLion\AiSentinel\Model\Storage\AllowlistStorage;
use Magento\Framework\Exception\LocalizedException;

/**
 * Allowlist and path rules: where they are published and whether the backend is in line with the module.
 */
class AccessRulesCheck implements EnvironmentCheckInterface
{
    /**
     * @param Config $config
     * @param AllowlistManager $allowlistManager
     * @param AllowlistStorage $allowlistStorage
     * @param PathRulePublisher $pathRulePublisher
     */
    public function __construct(
        private readonly Config $config,
        private readonly AllowlistManager $allowlistManager,
        private readonly AllowlistStorage $allowlistStorage,
        private readonly PathRulePublisher $pathRulePublisher
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return (string)__('Allowlist and path rules');
    }

    /**
     * @inheritDoc
     */
    public function run(bool $network): array
    {
        return array_merge($this->checkAllowlist($network), $this->checkPathRules($network));
    }

    /**
     * Checks the allowlist.
     *
     * @param bool $network
     * @return CheckResult[]
     */
    private function checkAllowlist(bool $network): array
    {
        $results = [];
        $status = $this->allowlistManager->getStatus($network);
        $counts = $this->allowlistStorage->countBySyncStatus();
        $total = array_sum($counts);
        if ($status['legacy'] !== []) {
            $results[] = CheckResult::warn(
                __('Allowlist'),
                __(
                    'The old "Never Block" setting still has %1 value(s): honoured by the module, not published.',
                    count($status['legacy'])
                ),
                __(
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    'Move them to AI Sentinel > Allowlist (split ranges wider than /16 IPv4 or /32 IPv6) and remove the setting from app/etc/config.php, env.php or the database.'
                )
            );
        }
        if (!$status['supported']) {
            $results[] = $status['ok'] === false
                ? CheckResult::fail(__('Allowlist'), $status['detail'])
                : CheckResult::info(__('Allowlist'), __('%1 entries. %2', $total, $status['detail']));
            return $results;
        }
        if ($status['ok'] === false) {
            $results[] = CheckResult::fail(
                __('Allowlist'),
                __('%1: %2', $status['backend'], $status['detail']),
                __('Until it is fixed, allowlisted addresses are only protected from the module, not at the edge.')
            );
        } else {
            $results[] = CheckResult::ok(__('Allowlist'), __('%1 entries. %2', $total, $status['detail']));
        }
        $failed = (int)($counts[AllowlistStorage::SYNC_FAILED] ?? 0)
            + (int)($counts[AllowlistStorage::SYNC_PENDING] ?? 0);
        if ($failed > 0) {
            $results[] = CheckResult::warn(
                __('Allowlist'),
                __('%1 entries are not published to %2 yet.', $failed, $status['backend']),
                __('See the "Error" column in AI Sentinel > Allowlist; the cron retries every 10 minutes.')
            );
        }
        return $results;
    }

    /**
     * Checks the path rules.
     *
     * @param bool $network
     * @return CheckResult[]
     */
    private function checkPathRules(bool $network): array
    {
        if (!$this->config->isPathRulesEnabled()) {
            return [CheckResult::info(__('Path rules'), __('Disabled.'))];
        }
        $backend = $this->pathRulePublisher->getBackend();
        if ($backend === null) {
            return [CheckResult::unsupported(
                __('Path rules'),
                __('Enabled, but the configured block backend cannot apply them (or blocking is disabled).')
            )];
        }
        $label = $backend instanceof BlockBackendInterface ? $backend->getLabel() : '-';
        $state = $this->pathRulePublisher->getState();
        if (!$network) {
            return [empty($state['error'])
                ? CheckResult::info(
                    __('Path rules'),
                    __('%1: last published %2 UTC (offline: not checked).', $label, $state['published_at'] ?? '-')
                )
                : CheckResult::fail(
                    __('Path rules'),
                    __('%1: the last publication failed: %2', $label, $state['error'])
                )];
        }
        try {
            $check = $backend->checkPathRules();
        } catch (LocalizedException $exception) {
            $check = ['ok' => false, 'detail' => $exception->getMessage(), 'published_hash' => null];
        }
        if (!$check['ok']) {
            return [CheckResult::fail(__('Path rules'), __('%1: %2', $label, $check['detail']))];
        }
        return [$check['published_hash'] === $this->pathRulePublisher->getDesiredHash()
            ? CheckResult::ok(
                __('Path rules'),
                __('%1: the published rules are up to date. %2', $label, $check['detail'])
            )
            : CheckResult::warn(
                __('Path rules'),
                __('%1: the published rules differ from the module\'s.', $label),
                // phpcs:ignore Generic.Files.LineLength.TooLong
                __('Publish them (AI Sentinel > Path Rules > Publish Now, or bin/magento magelion:aisentinel:path-rules publish).')
            )];
    }
}

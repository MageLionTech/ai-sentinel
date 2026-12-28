<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Doctor\Check;

use MageLion\AiSentinel\Api\EnvironmentCheckInterface;
use MageLion\AiSentinel\Api\PathRuleBackendInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Doctor\CheckResult;
use MageLion\AiSentinel\Model\Mitigation\Backend\BlockBackendPool;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Module\Manager as ModuleManager;

/**
 * Edge platform and block backend: whether one-click / automatic blocks can be applied where the
 * store's traffic really goes through, reusing the read-only check() of the backend.
 */
class BlockingCheck implements EnvironmentCheckInterface
{
    /**
     * @param Config $config
     * @param BlockBackendPool $backendPool
     * @param ModuleManager $moduleManager
     */
    public function __construct(
        private readonly Config $config,
        private readonly BlockBackendPool $backendPool,
        private readonly ModuleManager $moduleManager
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return (string)__('Edge platform and blocking');
    }

    /**
     * @inheritDoc
     */
    public function run(bool $network): array
    {
        $backends = $this->backendPool->getOptions();
        $platform = $this->config->getMitigationPlatform();
        $results = [];
        $results[] = isset($backends[$platform])
            ? CheckResult::ok(
                __('Edge platform'),
                __('%1: mitigation guide and one-click blocking available.', $platform)
            )
            : CheckResult::unsupported(
                __('Edge platform'),
                __(
                    '%1: mitigation guide only; there is no block backend for it (available: %2).',
                    $platform,
                    implode(', ', array_keys($backends))
                ),
                __(
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    'Block in a backend the traffic also goes through (e.g. nginx behind it), or add a backend in a module (see DEVELOPMENT.md, "Adding a block backend").'
                )
            );
        if ($this->moduleManager->isEnabled('Fastly_Cdn') && $platform !== 'fastly') {
            $results[] = CheckResult::warn(
                __('Edge platform'),
                __('The Fastly module is installed but the edge platform is "%1".', $platform),
                __('If the store is behind Fastly, choose Fastly.')
            );
        }

        if (!$this->config->isBlockEnabled()) {
            $results[] = CheckResult::info(
                __('Blocking'),
                __('Disabled: alerts give a mitigation guide; nothing is blocked from the admin nor automatically.')
            );
            return $results;
        }
        try {
            $backend = $this->backendPool->getActive();
        } catch (LocalizedException $exception) {
            $results[] = CheckResult::fail(
                __('Block backend'),
                $exception->getMessage(),
                __('Available: %1', implode(', ', array_keys($backends)))
            );
            return $results;
        }
        $label = sprintf('%s (%s)', $backend->getLabel(), $backend->getCode());
        if (isset($backends[$platform]) && $backend->getCode() !== $platform) {
            $results[] = CheckResult::warn(
                __('Block backend'),
                __('%1 differs from the edge platform "%2".', $label, $platform),
                __('Make sure the traffic goes through both, or the blocks will not apply.')
            );
        }
        if (!$backend->isConfigured()) {
            $results[] = CheckResult::fail(
                __('Block backend'),
                __('%1 is not configured.', $label),
                __('Complete its section in the configuration and run bin/magento magelion:aisentinel:block:check.')
            );
            return $results;
        }
        $check = $network ? $backend->check(false) : $backend->getCachedCheck();
        if ($check === null) {
            $results[] = CheckResult::info(
                __('Block backend'),
                __('%1: not checked (offline; no cached result).', $label)
            );
            return $results;
        }
        foreach ($check['checks'] as $item) {
            $results[] = match (true) {
                $item['ok'] => CheckResult::ok($label . ': ' . $item['label'], $item['detail']),
                ($item['scope'] ?? '') === 'allowlist' => CheckResult::warn(
                    $label . ': ' . $item['label'],
                    $item['detail']
                ),
                default => CheckResult::fail($label . ': ' . $item['label'], $item['detail']),
            };
        }
        $results[] = $check['ok']
            ? CheckResult::ok(__('IP blocks'), __('Ready in %1.', $label))
            : CheckResult::fail(
                __('IP blocks'),
                __('Not ready in %1.', $label),
                __('Fix the checks above (bin/magento magelion:aisentinel:block:check).')
            );
        $results[] = $backend->getRuleTarget() === null
            ? CheckResult::unsupported(
                __('Rule blocks'),
                __('%1 cannot block by user agent, fingerprint or path.', $label),
                $backend instanceof PathRuleBackendInterface
                    ? __('Paths can still be blocked for everyone with AI Sentinel > Path Rules.')
                    : ''
            )
            : ($check['rules_ok']
                ? CheckResult::ok(__('Rule blocks'), __('Ready in %1.', $label))
                : CheckResult::fail(__('Rule blocks'), __('Not ready in %1.', $label)));
        return $results;
    }
}

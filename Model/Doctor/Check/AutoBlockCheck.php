<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Doctor\Check;

use MageLion\AiSentinel\Api\EnvironmentCheckInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\AutoBlock\AutoBlockPolicy;
use MageLion\AiSentinel\Model\Doctor\CheckResult;
use MageLion\AiSentinel\Model\Source\Pool;

/**
 * Automatic blocking: its prerequisites and, per enabled source, whether a verifier covers it (an
 * alert no verifier supports is notified but never blocked automatically).
 */
class AutoBlockCheck implements EnvironmentCheckInterface
{
    /**
     * @param Config $config
     * @param AutoBlockPolicy $policy
     * @param Pool $sourcePool
     */
    public function __construct(
        private readonly Config $config,
        private readonly AutoBlockPolicy $policy,
        private readonly Pool $sourcePool
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return (string)__('Automatic blocking');
    }

    /**
     * @inheritDoc
     */
    public function run(bool $network): array
    {
        if (!$this->config->isAutoBlockEnabled()) {
            return [CheckResult::info(__('Automatic blocking'), __('Disabled.'))];
        }
        $results = [];
        $mode = $this->config->isAutoBlockLive() ? 'live' : 'dry_run';
        $results[] = CheckResult::ok(__('Automatic blocking'), __(
            'Enabled (%1). AI verdict malicious with confidence >= %2 and severity >= %3.',
            $mode,
            $this->config->getAutoBlockMinConfidence(),
            $this->config->getAutoBlockMinSeverity()
        ));
        if (!$this->config->isAiEnabled()) {
            $results[] = CheckResult::fail(
                __('AI'),
                __('Disabled: automatic blocking needs the AI verdict, so it never blocks.')
            );
        }
        if (!$this->config->isBlockEnabled()) {
            $results[] = CheckResult::fail(
                __('Blocking'),
                __('Disabled: automatic blocking has no backend to write to.')
            );
        }
        $verifiers = $this->policy->getVerifiers();
        foreach ($this->sourcePool->getAll() as $code => $source) {
            if (!$this->config->isSourceEnabled($code)) {
                continue;
            }
            $covering = [];
            foreach ($verifiers as $verifierCode => $verifier) {
                if ($verifier->supports(['source_code' => $code])) {
                    $covering[] = $verifierCode;
                }
            }
            $label = __('Verification of "%1"', $code);
            $results[] = $covering
                ? CheckResult::ok($label, __('By %1.', implode(', ', $covering)))
                : CheckResult::warn(
                    $label,
                    __('No verifier enabled for this source: its alerts are notified but never blocked automatically.'),
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    __('Enable the verifier of the tool that holds the logs (New Relic, Loki or Elasticsearch / OpenSearch) for this source.')
                );
        }
        return $results;
    }
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Analysis\Rule;

use MageLion\AiSentinel\Api\RuleInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Analysis\Evidence;
use MageLion\AiSentinel\Model\Analysis\Finding;
use MageLion\AiSentinel\Model\Analysis\Severity;

/**
 * An IP whose requests are mostly 404: it is guessing URLs instead of following links. The minimum
 * volume keeps a crawler that hit a few removed products from counting.
 */
class ErrorRatioRule implements RuleInterface
{
    public const CODE = 'error_ratio';

    /**
     * @param Config $config
     */
    public function __construct(private readonly Config $config)
    {
    }

    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return self::CODE;
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return (string)__('High ratio of 404 responses');
    }

    /**
     * @inheritDoc
     */
    public function evaluate(Evidence $evidence, array $subjects): array
    {
        $level = $this->config->getRuleLevel(self::CODE);
        if ($level === Severity::DISABLED) {
            return [];
        }
        $minRequests = $this->config->getErrorRatioMinRequests();
        $minPercent = $this->config->getErrorRatioMinPercent();

        $findings = [];
        foreach ($evidence->getProfiles() as $profile) {
            if (
                $profile['requests'] === null || $profile['pct_404'] === null
                || $profile['requests'] < $minRequests || $profile['pct_404'] < $minPercent
            ) {
                continue;
            }
            $findings[] = new Finding(
                ruleCode: self::CODE,
                level: $level,
                ip: $profile['ip'],
                count: $profile['requests'],
                examples: [sprintf('%s%% 404 / %d req', round($profile['pct_404'], 1), $profile['requests'])]
            );
        }
        return $findings;
    }
}

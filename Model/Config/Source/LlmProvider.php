<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Config\Source;

use MageLion\AiSentinel\Model\Llm\ProviderPool;
use Magento\Framework\Data\OptionSourceInterface;

/**
 * LLM providers available for the analysis: the ones registered in the provider pool, so a provider
 * added by another module through di.xml is selectable too (labelled by its code).
 */
class LlmProvider implements OptionSourceInterface
{
    public const OPENAI_COMPATIBLE = 'openai_compatible';
    public const ANTHROPIC = 'anthropic';

    /**
     * @param ProviderPool $providerPool
     */
    public function __construct(private readonly ProviderPool $providerPool)
    {
    }

    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        $labels = [
            self::OPENAI_COMPATIBLE => __('OpenAI-compatible (OpenAI, LiteLLM, Azure...)'),
            self::ANTHROPIC => __('Anthropic'),
        ];
        $options = [];
        foreach ($this->providerPool->getCodes() as $code) {
            $options[] = ['value' => $code, 'label' => $labels[$code] ?? $code];
        }
        return $options;
    }
}

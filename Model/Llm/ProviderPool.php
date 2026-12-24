<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Llm;

use MageLion\AiSentinel\Api\LlmProviderInterface;

/**
 * LLM providers by code, registered via di.xml.
 */
class ProviderPool
{
    /**
     * @param LlmProviderInterface[] $providers Keyed by code.
     */
    public function __construct(private readonly array $providers = [])
    {
    }

    /**
     * @param string $code
     * @return LlmProviderInterface|null
     */
    public function get(string $code): ?LlmProviderInterface
    {
        $provider = $this->providers[$code] ?? null;
        return $provider instanceof LlmProviderInterface ? $provider : null;
    }

    /**
     * @return string[] Codes of the registered providers.
     */
    public function getCodes(): array
    {
        return array_keys(array_filter($this->providers, static fn($provider): bool => $provider instanceof LlmProviderInterface));
    }
}

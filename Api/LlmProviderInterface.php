<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Api;

use MageLion\AiSentinel\Exception\LlmException;
use MageLion\AiSentinel\Model\Llm\LlmRequest;
use MageLion\AiSentinel\Model\Llm\LlmResponse;

/**
 * An LLM vendor API able to return structured output. Registered in the "providers" argument of
 * {@see \MageLion\AiSentinel\Model\Llm\ProviderPool} (item name = code, selectable in the config).
 *
 * Own implementation on purpose: the module depends on no other AI module, so it works on its own.
 */
interface LlmProviderInterface
{
    /**
     * @return string
     */
    public function getCode(): string;

    /**
     * @param LlmRequest $request
     * @return LlmResponse
     * @throws LlmException When the call fails or the answer has no content.
     */
    public function complete(LlmRequest $request): LlmResponse;
}

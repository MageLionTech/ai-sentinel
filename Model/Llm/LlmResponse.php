<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Llm;

/**
 * Answer of the provider: the decoded structured output (null if it was not valid JSON) and usage.
 * The output is untrusted: the caller validates it against the schema before using any value.
 */
class LlmResponse
{
    /**
     * @param array|null $output Decoded answer.
     * @param string $rawOutput Answer text as received, for storage and debugging.
     * @param int $inputTokens
     * @param int $outputTokens
     */
    public function __construct(
        private readonly ?array $output,
        private readonly string $rawOutput,
        private readonly int $inputTokens,
        private readonly int $outputTokens
    ) {
    }

    /**
     * @return array|null
     */
    public function getOutput(): ?array
    {
        return $this->output;
    }

    /**
     * @return string
     */
    public function getRawOutput(): string
    {
        return $this->rawOutput;
    }

    /**
     * @return int
     */
    public function getInputTokens(): int
    {
        return $this->inputTokens;
    }

    /**
     * @return int
     */
    public function getOutputTokens(): int
    {
        return $this->outputTokens;
    }
}

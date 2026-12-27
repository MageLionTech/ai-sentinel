<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Llm;

/**
 * One structured-output completion: a system prompt, one user message and the JSON schema the
 * answer must follow. No conversation, no tools loop: this module only ever asks for a verdict.
 */
class LlmRequest
{
    /**
     * @param string $model
     * @param string|null $baseUrl
     * @param string|null $apiKey
     * @param int $timeout Seconds.
     * @param int $maxTokens
     * @param float $temperature
     * @param string $systemPrompt
     * @param string $userContent
     * @param string $schemaName
     * @param array $schema JSON schema of the expected answer.
     * @param string $structuredOutput One of the StructuredOutputMode constants (OpenAI-compatible only).
     */
    public function __construct(
        private readonly string $model,
        private readonly ?string $baseUrl,
        private readonly ?string $apiKey,
        private readonly int $timeout,
        private readonly int $maxTokens,
        private readonly float $temperature,
        private readonly string $systemPrompt,
        private readonly string $userContent,
        private readonly string $schemaName,
        private readonly array $schema,
        private readonly string $structuredOutput
    ) {
    }

    /**
     * Returns the model to ask.
     *
     * @return string
     */
    public function getModel(): string
    {
        return $this->model;
    }

    /**
     * Returns the API base URL, or null for the provider default.
     *
     * @return string|null
     */
    public function getBaseUrl(): ?string
    {
        return $this->baseUrl;
    }

    /**
     * Returns the API key, if any.
     *
     * @return string|null
     */
    public function getApiKey(): ?string
    {
        return $this->apiKey;
    }

    /**
     * Returns the request timeout in seconds.
     *
     * @return int
     */
    public function getTimeout(): int
    {
        return $this->timeout;
    }

    /**
     * Returns the maximum number of tokens of the answer.
     *
     * @return int
     */
    public function getMaxTokens(): int
    {
        return $this->maxTokens;
    }

    /**
     * Returns the sampling temperature.
     *
     * @return float
     */
    public function getTemperature(): float
    {
        return $this->temperature;
    }

    /**
     * Returns the system prompt.
     *
     * @return string
     */
    public function getSystemPrompt(): string
    {
        return $this->systemPrompt;
    }

    /**
     * Returns the user message.
     *
     * @return string
     */
    public function getUserContent(): string
    {
        return $this->userContent;
    }

    /**
     * Returns the name of the expected answer schema.
     *
     * @return string
     */
    public function getSchemaName(): string
    {
        return $this->schemaName;
    }

    /**
     * Returns the JSON schema the answer must follow.
     *
     * @return array
     */
    public function getSchema(): array
    {
        return $this->schema;
    }

    /**
     * Returns the structured output mode to use.
     *
     * @return string
     */
    public function getStructuredOutput(): string
    {
        return $this->structuredOutput;
    }
}

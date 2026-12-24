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
     * @return string
     */
    public function getModel(): string
    {
        return $this->model;
    }

    /**
     * @return string|null
     */
    public function getBaseUrl(): ?string
    {
        return $this->baseUrl;
    }

    /**
     * @return string|null
     */
    public function getApiKey(): ?string
    {
        return $this->apiKey;
    }

    /**
     * @return int
     */
    public function getTimeout(): int
    {
        return $this->timeout;
    }

    /**
     * @return int
     */
    public function getMaxTokens(): int
    {
        return $this->maxTokens;
    }

    /**
     * @return float
     */
    public function getTemperature(): float
    {
        return $this->temperature;
    }

    /**
     * @return string
     */
    public function getSystemPrompt(): string
    {
        return $this->systemPrompt;
    }

    /**
     * @return string
     */
    public function getUserContent(): string
    {
        return $this->userContent;
    }

    /**
     * @return string
     */
    public function getSchemaName(): string
    {
        return $this->schemaName;
    }

    /**
     * @return array
     */
    public function getSchema(): array
    {
        return $this->schema;
    }

    /**
     * @return string
     */
    public function getStructuredOutput(): string
    {
        return $this->structuredOutput;
    }
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Llm\Http;

use MageLion\AiSentinel\Exception\LlmException;
use MageLion\AiSentinel\Model\Config\Source\LlmProvider;
use MageLion\AiSentinel\Model\Llm\LlmRequest;
use MageLion\AiSentinel\Model\Llm\LlmResponse;

/**
 * Anthropic Messages API. Structured output through a forced tool: the model must "call" the only
 * tool, whose input schema is the expected answer, so the answer arrives as the tool input.
 */
class Anthropic extends AbstractHttpProvider
{
    private const DEFAULT_BASE_URL = 'https://api.anthropic.com';
    private const API_VERSION = '2023-06-01';

    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return LlmProvider::ANTHROPIC;
    }

    /**
     * @inheritDoc
     */
    protected function resolveBaseUrl(?string $configured): string
    {
        return rtrim($configured ?: self::DEFAULT_BASE_URL, '/') . '/';
    }

    /**
     * @inheritDoc
     */
    protected function getEndpointPath(): string
    {
        return 'v1/messages';
    }

    /**
     * @inheritDoc
     */
    protected function buildHeaders(LlmRequest $request): array
    {
        return [
            'Content-Type' => 'application/json',
            'x-api-key' => (string)$request->getApiKey(),
            'anthropic-version' => self::API_VERSION,
        ];
    }

    /**
     * @inheritDoc
     */
    protected function buildPayload(LlmRequest $request): array
    {
        return [
            'model' => $request->getModel(),
            'max_tokens' => $request->getMaxTokens(),
            'temperature' => $request->getTemperature(),
            'system' => $request->getSystemPrompt(),
            'messages' => [['role' => 'user', 'content' => $request->getUserContent()]],
            'tools' => [[
                'name' => $request->getSchemaName(),
                'description' => 'Submit the analysis result.',
                'input_schema' => $request->getSchema(),
            ]],
            'tool_choice' => ['type' => 'tool', 'name' => $request->getSchemaName()],
        ];
    }

    /**
     * @inheritDoc
     */
    protected function parseResponse(array $body): LlmResponse
    {
        $block = $this->findToolUse((array)($body['content'] ?? []));
        if ($block === null) {
            throw new LlmException(__('The Anthropic provider returned no tool call with the result.'));
        }
        $input = $block['input'] ?? null;
        $usage = (array)($body['usage'] ?? []) + ['input_tokens' => 0, 'output_tokens' => 0];
        return new LlmResponse(
            is_array($input) ? $input : null,
            (string)json_encode($input, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            (int)$usage['input_tokens'],
            (int)$usage['output_tokens']
        );
    }

    /**
     * Returns the first tool_use content block of the answer, or null.
     *
     * @param array $blocks Content blocks of the answer.
     * @return array|null The forced tool call.
     */
    private function findToolUse(array $blocks): ?array
    {
        foreach ($blocks as $block) {
            if (is_array($block) && ($block['type'] ?? null) === 'tool_use') {
                return $block;
            }
        }
        return null;
    }
}

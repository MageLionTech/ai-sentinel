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
use MageLion\AiSentinel\Model\Config\Source\StructuredOutputMode;
use MageLion\AiSentinel\Model\Llm\LlmRequest;
use MageLion\AiSentinel\Model\Llm\LlmResponse;

/**
 * OpenAI Chat Completions API and everything compatible with it (LiteLLM, Azure OpenAI, vLLM...).
 * Structured output via "response_format": a strict JSON schema, or JSON mode with the schema in the
 * prompt for models behind a gateway that do not support schemas.
 */
class OpenAiCompatible extends AbstractHttpProvider
{
    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return LlmProvider::OPENAI_COMPATIBLE;
    }

    /**
     * @inheritDoc
     */
    protected function resolveBaseUrl(?string $configured): string
    {
        if ($configured === null || $configured === '') {
            throw new LlmException(
                __('The OpenAI-compatible provider requires a base URL (e.g. https://api.openai.com/v1).')
            );
        }
        return rtrim($configured, '/') . '/';
    }

    /**
     * @inheritDoc
     */
    protected function getEndpointPath(): string
    {
        return 'chat/completions';
    }

    /**
     * @inheritDoc
     */
    protected function buildHeaders(LlmRequest $request): array
    {
        $headers = ['Content-Type' => 'application/json'];
        if ($request->getApiKey() !== null && $request->getApiKey() !== '') {
            $headers['Authorization'] = 'Bearer ' . $request->getApiKey();
        }
        return $headers;
    }

    /**
     * @inheritDoc
     */
    protected function buildPayload(LlmRequest $request): array
    {
        $systemPrompt = $request->getSystemPrompt();
        $payload = [
            'model' => $request->getModel(),
            'temperature' => $request->getTemperature(),
            'max_tokens' => $request->getMaxTokens(),
        ];
        if ($request->getStructuredOutput() === StructuredOutputMode::JSON_SCHEMA) {
            $payload['response_format'] = [
                'type' => 'json_schema',
                'json_schema' => [
                    'name' => $request->getSchemaName(),
                    'strict' => true,
                    'schema' => $request->getSchema(),
                ],
            ];
        } else {
            if ($request->getStructuredOutput() === StructuredOutputMode::JSON_OBJECT) {
                $payload['response_format'] = ['type' => 'json_object'];
            }
            $systemPrompt .= "\n\nAnswer with one JSON object, and nothing else, valid against this JSON schema:\n"
                . json_encode($request->getSchema(), JSON_UNESCAPED_SLASHES);
        }
        $payload['messages'] = [
            ['role' => 'system', 'content' => $systemPrompt],
            ['role' => 'user', 'content' => $request->getUserContent()],
        ];
        return $payload;
    }

    /**
     * @inheritDoc
     */
    protected function parseResponse(array $body): LlmResponse
    {
        $content = $body['choices'][0]['message']['content'] ?? null;
        if (!is_string($content) || $content === '') {
            throw new LlmException(__('The OpenAI-compatible provider returned no content.'));
        }
        $usage = is_array($body['usage'] ?? null) ? $body['usage'] : [];
        return new LlmResponse(
            $this->decodeJsonText($content),
            $content,
            (int)($usage['prompt_tokens'] ?? 0),
            (int)($usage['completion_tokens'] ?? 0)
        );
    }
}

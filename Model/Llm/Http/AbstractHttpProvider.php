<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Llm\Http;

use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use MageLion\AiSentinel\Api\LlmProviderInterface;
use MageLion\AiSentinel\Exception\LlmException;
use MageLion\AiSentinel\Model\Llm\LlmRequest;
use MageLion\AiSentinel\Model\Llm\LlmResponse;
use Psr\Log\LoggerInterface;

/**
 * Shared HTTP plumbing for JSON-over-REST LLM providers. Subclasses only translate to/from their
 * vendor's wire format; request and error handling live here once.
 */
abstract class AbstractHttpProvider implements LlmProviderInterface
{
    /**
     * @param LoggerInterface $logger
     */
    public function __construct(private readonly LoggerInterface $logger)
    {
    }

    /**
     * @inheritDoc
     */
    public function complete(LlmRequest $request): LlmResponse
    {
        $client = new Client([
            'base_uri' => $this->resolveBaseUrl($request->getBaseUrl()),
            'timeout' => $request->getTimeout(),
            // No LLM endpoint legitimately redirects a POST, and following one is dangerous: on a
            // cross-origin redirect Guzzle strips only "Authorization" and "Cookie", so a provider
            // authenticating with another header (Anthropic's "x-api-key") would replay its key and
            // the whole body to whatever host the redirect names.
            'allow_redirects' => false,
        ]);

        try {
            $httpResponse = $client->post($this->getEndpointPath(), [
                'headers' => $this->buildHeaders($request),
                'json' => $this->buildPayload($request),
            ]);
        } catch (GuzzleException $exception) {
            // The message may contain the response body, never the request headers (the key).
            $this->logger->error(sprintf('[%s] HTTP call failed: %s', $this->getCode(), $exception->getMessage()));
            throw new LlmException(
                __(
                    'The AI provider "%1" could not be reached: %2',
                    $this->getCode(),
                    $this->shorten($exception->getMessage())
                ),
                $exception instanceof \Exception ? $exception : null
            );
        }

        $body = json_decode((string)$httpResponse->getBody(), true);
        if (!is_array($body)) {
            throw new LlmException(__('The AI provider "%1" returned a response that is not JSON.', $this->getCode()));
        }
        return $this->parseResponse($body);
    }

    /**
     * Decodes an answer text as a JSON object, removing a surrounding Markdown code fence.
     *
     * @param string $text Answer text that should be a JSON object, maybe wrapped in a Markdown fence.
     * @return array|null
     */
    protected function decodeJsonText(string $text): ?array
    {
        $text = trim($text);
        if (preg_match('/^```(?:json)?\s*(.*?)\s*```$/si', $text, $matches)) {
            $text = $matches[1];
        }
        $decoded = json_decode($text, true);
        return is_array($decoded) ? $decoded : null;
    }

    /**
     * Truncates an error message to 300 characters.
     *
     * @param string $message
     * @return string
     */
    private function shorten(string $message): string
    {
        return mb_strimwidth($message, 0, 300, '…');
    }

    /**
     * Returns the validated base URL of the provider API.
     *
     * @param string|null $configured
     * @return string Base URL actually used, with a trailing slash.
     * @throws LlmException
     */
    abstract protected function resolveBaseUrl(?string $configured): string;

    /**
     * Returns the path of the completion endpoint.
     *
     * @return string Path appended to the base URL.
     */
    abstract protected function getEndpointPath(): string;

    /**
     * Builds the HTTP headers of the request.
     *
     * @param LlmRequest $request
     * @return array HTTP headers, including authentication.
     */
    abstract protected function buildHeaders(LlmRequest $request): array;

    /**
     * Builds the JSON body of the request in the vendor format.
     *
     * @param LlmRequest $request
     * @return array
     */
    abstract protected function buildPayload(LlmRequest $request): array;

    /**
     * Converts the decoded vendor response into an LLM response.
     *
     * @param array $body
     * @return LlmResponse
     * @throws LlmException
     */
    abstract protected function parseResponse(array $body): LlmResponse;
}

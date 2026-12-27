<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Doctor\Check;

use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Exception\RequestException;
use MageLion\AiSentinel\Api\EnvironmentCheckInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Config\Source\LlmProvider;
use MageLion\AiSentinel\Model\Doctor\CheckResult;

/**
 * AI analysis: configuration and, with network checks, whether the provider answers and offers the
 * model. Lists the models ("GET models"), which costs no tokens; never asks for a completion.
 */
class AiCheck implements EnvironmentCheckInterface
{
    private const TIMEOUT = 10;
    private const ANTHROPIC_BASE_URL = 'https://api.anthropic.com';
    private const ANTHROPIC_VERSION = '2023-06-01';

    /**
     * @param Config $config
     */
    public function __construct(private readonly Config $config)
    {
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return (string)__('AI analysis');
    }

    /**
     * @inheritDoc
     */
    public function run(bool $network): array
    {
        if (!$this->config->isAiEnabled()) {
            return [CheckResult::info(
                __('AI'),
                __('Disabled: alerts are analysed by the rules only and nothing is blocked automatically.')
            )];
        }
        $provider = $this->config->getAiProvider();
        $model = $this->config->getAiModel();
        $baseUrl = $this->config->getAiBaseUrl();
        $apiKey = $this->config->getAiApiKey();
        $results = [];
        $missing = [];
        if ($model === '') {
            $missing[] = __('model');
        }
        if ($provider === LlmProvider::OPENAI_COMPATIBLE && $baseUrl === null) {
            $missing[] = __('base URL');
        }
        if ($apiKey === null && $provider === LlmProvider::ANTHROPIC) {
            $missing[] = __('API key');
        }
        if ($missing) {
            return [CheckResult::fail(
                __('AI'),
                __('Enabled but missing: %1.', implode(', ', $missing)),
                __('Complete AI analysis in the configuration.')
            )];
        }
        $results[] = CheckResult::ok(__('AI'), __('Provider %1, model %2.', $provider, $model));
        $context = $this->config->getAiBusinessContext();
        $results[] = $context === ''
            ? CheckResult::warn(
                __('Business context'),
                __('Empty.'),
                __(
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    'Describe the legitimate traffic of the store (integrations, rates, countries): it makes the verdicts much more accurate.'
                )
            )
            : CheckResult::ok(__('Business context'), __('%1 characters.', mb_strlen($context)));
        if ($network) {
            $results[] = $this->ping($provider, $baseUrl, $apiKey, $model);
        }
        return $results;
    }

    /**
     * Checks that the provider answers the models endpoint with the configured credentials.
     *
     * @param string $provider
     * @param string|null $baseUrl
     * @param string|null $apiKey
     * @param string $model
     * @return CheckResult
     */
    private function ping(string $provider, ?string $baseUrl, ?string $apiKey, string $model): CheckResult
    {
        $label = __('Provider reachable');
        if ($provider === LlmProvider::ANTHROPIC) {
            $url = rtrim($baseUrl ?: self::ANTHROPIC_BASE_URL, '/') . '/v1/models';
            $headers = ['x-api-key' => (string)$apiKey, 'anthropic-version' => self::ANTHROPIC_VERSION];
        } else {
            $url = rtrim((string)$baseUrl, '/') . '/models';
            $headers = $apiKey === null ? [] : ['Authorization' => 'Bearer ' . $apiKey];
        }
        try {
            $response = (new Client(['timeout' => self::TIMEOUT]))->get($url, ['headers' => $headers]);
        } catch (RequestException $exception) {
            $status = $exception->getResponse()?->getStatusCode();
            if ($status === 401 || $status === 403) {
                return CheckResult::fail(
                    $label,
                    __('%1 rejected the API key (HTTP %2).', $url, $status),
                    __('Check the API key.')
                );
            }
            return CheckResult::warn(
                $label,
                __('%1 answered HTTP %2; the provider may not list models.', $url, $status ?? '-')
            );
        } catch (GuzzleException $exception) {
            return CheckResult::fail(
                $label,
                __('%1 is not reachable: %2', $url, $exception->getMessage()),
                __('Check the base URL and the outbound network.')
            );
        }
        $body = json_decode((string)$response->getBody(), true);
        $ids = is_array($body['data'] ?? null) ? array_column($body['data'], 'id') : [];
        if ($ids === []) {
            return CheckResult::ok($label, __('%1 answered (no model list to compare).', $url));
        }
        return in_array($model, $ids, true)
            ? CheckResult::ok($label, __('%1 answered and offers the model %2.', $url, $model))
            : CheckResult::warn(
                $label,
                __('%1 answered but does not list the model %2.', $url, $model),
                __('Available: %1', implode(', ', array_slice($ids, 0, 10)))
            );
    }
}

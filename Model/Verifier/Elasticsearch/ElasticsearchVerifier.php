<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Verifier\Elasticsearch;

use MageLion\AiSentinel\Model\Network\CidrMatcher;
use MageLion\AiSentinel\Model\Verifier\AbstractLogVerifier;
use Psr\Log\LoggerInterface;

/**
 * Confirms the traffic of the address by counting its log documents of the last minutes in
 * Elasticsearch (7, 8, 9) or OpenSearch (POST /<index>/_count), e.g. for alerts sent by Kibana.
 */
class ElasticsearchVerifier extends AbstractLogVerifier
{
    // phpcs:disable Generic.CodeAnalysis.UselessOverridingMethod -- it narrows the config type and keeps it
    /**
     * @param ElasticsearchConfig $esConfig
     * @param CidrMatcher $cidrMatcher
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly ElasticsearchConfig $esConfig,
        CidrMatcher $cidrMatcher,
        LoggerInterface $logger
    ) {
        parent::__construct($esConfig, $cidrMatcher, $logger);
    }
    // phpcs:enable Generic.CodeAnalysis.UselessOverridingMethod

    /**
     * @inheritDoc
     */
    protected function getBackendName(): string
    {
        return 'Elasticsearch';
    }

    /**
     * @inheritDoc
     */
    protected function getConfigurationError(): ?string
    {
        if ($this->esConfig->getUrl() === '') {
            return (string)__('missing or invalid URL');
        }
        if ($this->esConfig->getIndex() === '') {
            return (string)__('invalid index pattern');
        }
        if ($this->esConfig->getIpField() === '' || $this->esConfig->getTimestampField() === '') {
            return (string)__('invalid field name');
        }
        return match ($this->esConfig->getAuthType()) {
            ElasticsearchConfig::AUTH_NONE => null,
            ElasticsearchConfig::AUTH_API_KEY => $this->esConfig->getApiKey() === ''
                ? (string)__('missing API key')
                : null,
            ElasticsearchConfig::AUTH_BASIC => $this->esConfig->getUsername() === ''
                || $this->esConfig->getPassword() === ''
                ? (string)__('missing user or password')
                : null,
            default => (string)__('unknown authentication type'),
        };
    }

    /**
     * @inheritDoc
     */
    protected function countRequests(string $ip): int
    {
        $query = [
            'bool' => [
                'filter' => [
                    ['term' => [$this->esConfig->getIpField() => $ip]],
                    ['range' => [$this->esConfig->getTimestampField() => [
                        'gte' => 'now-' . $this->esConfig->getWindowMinutes() . 'm',
                    ]]],
                ],
            ],
        ];
        $body = $this->requestJson(
            'POST',
            $this->esConfig->getUrl() . '/' . $this->esConfig->getIndex() . '/_count',
            ['headers' => $this->getHeaders(), 'json' => ['query' => $query]],
            $this->esConfig->isTlsVerified()
        );
        $failedShards = (int)($body['_shards']['failed'] ?? 0);
        if ($failedShards > 0) {
            $reason = $body['_shards']['failures'][0]['reason']['reason'] ?? 'unknown reason';
            throw new \RuntimeException(sprintf(
                '%d shard(s) failed: %s',
                $failedShards,
                mb_strimwidth((string)$reason, 0, 160, '…')
            ));
        }
        if (!isset($body['count']) || !is_int($body['count'])) {
            throw new \RuntimeException('the answer has no count');
        }
        return $body['count'];
    }

    /**
     * Builds the request headers, with the configured authentication.
     *
     * @return array
     */
    private function getHeaders(): array
    {
        $headers = ['Accept' => 'application/json'];
        $authType = $this->esConfig->getAuthType();
        if ($authType === ElasticsearchConfig::AUTH_API_KEY) {
            $headers['Authorization'] = 'ApiKey ' . $this->esConfig->getApiKey();
        } elseif ($authType === ElasticsearchConfig::AUTH_BASIC) {
            $headers['Authorization'] = 'Basic ' . base64_encode(
                $this->esConfig->getUsername() . ':' . $this->esConfig->getPassword()
            );
        }
        return $headers;
    }
}

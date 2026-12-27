<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Verifier\Loki;

use MageLion\AiSentinel\Model\Network\CidrMatcher;
use MageLion\AiSentinel\Model\Verifier\AbstractLogVerifier;
use Psr\Log\LoggerInterface;

/**
 * Confirms the traffic of the address with an instant LogQL metric query to Grafana Loki
 * (GET /loki/api/v1/query), e.g. for alerts sent by Grafana.
 */
class LokiVerifier extends AbstractLogVerifier
{
    private const QUERY_PATH = '/loki/api/v1/query';

    // phpcs:disable Generic.CodeAnalysis.UselessOverridingMethod -- it narrows the config type and keeps it
    /**
     * @param LokiConfig $lokiConfig
     * @param CidrMatcher $cidrMatcher
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly LokiConfig $lokiConfig,
        CidrMatcher $cidrMatcher,
        LoggerInterface $logger
    ) {
        parent::__construct($lokiConfig, $cidrMatcher, $logger);
    }
    // phpcs:enable Generic.CodeAnalysis.UselessOverridingMethod

    /**
     * @inheritDoc
     */
    protected function getBackendName(): string
    {
        return 'Loki';
    }

    /**
     * @inheritDoc
     */
    protected function getConfigurationError(): ?string
    {
        if ($this->lokiConfig->getUrl() === '') {
            return (string)__('missing or invalid URL');
        }
        return match ($this->lokiConfig->getAuthType()) {
            LokiConfig::AUTH_NONE => null,
            LokiConfig::AUTH_BASIC => $this->lokiConfig->getUsername() === '' || $this->lokiConfig->getPassword() === ''
                ? (string)__('missing user or password')
                : null,
            LokiConfig::AUTH_BEARER => $this->lokiConfig->getToken() === '' ? (string)__('missing token') : null,
            default => (string)__('unknown authentication type'),
        };
    }

    /**
     * @inheritDoc
     */
    protected function countRequests(string $ip): int
    {
        // {ip} sits inside a double-quoted LogQL string: escape it as such (a no-op for a canonical IP).
        // phpcs:ignore Magento2.Functions.DiscouragedFunction -- LogQL string escaping, no Magento equivalent
        $query = str_replace('{ip}', addcslashes($ip, '\\"'), $this->lokiConfig->getQuery());
        $body = $this->requestJson('GET', $this->lokiConfig->getUrl() . self::QUERY_PATH, [
            'headers' => $this->getHeaders(),
            'query' => ['query' => $query],
        ]);
        if (($body['status'] ?? null) !== 'success') {
            throw new \RuntimeException(mb_strimwidth((string)($body['error'] ?? 'unsuccessful query'), 0, 200, '…'));
        }
        return $this->sumResult($body['data'] ?? []);
    }

    /**
     * Sums the samples of a Loki instant query result.
     *
     * @param array $data "data" of the Loki answer.
     * @return int Sum of the samples of a vector, or the scalar.
     * @throws \RuntimeException For log streams or matrices: the query must be an instant metric query.
     */
    private function sumResult(array $data): int
    {
        $result = $data['result'] ?? null;
        $type = $data['resultType'] ?? null;
        if ($type === 'scalar' && is_array($result) && is_numeric($result[1] ?? null)) {
            return (int)floor((float)$result[1]);
        }
        if ($type !== 'vector' || !is_array($result)) {
            throw new \RuntimeException(sprintf(
                'the LogQL query returned a "%s", it must return a number (e.g. sum(count_over_time(...)))',
                is_string($type) ? $type : '?'
            ));
        }
        $total = 0.0;
        foreach ($result as $sample) {
            $value = $sample['value'][1] ?? null;
            if (!is_numeric($value)) {
                throw new \RuntimeException('the LogQL result has a non-numeric sample');
            }
            $total += (float)$value;
        }
        return (int)floor($total);
    }

    /**
     * Builds the HTTP headers of the Loki request, including tenant and authentication.
     *
     * @return array
     */
    private function getHeaders(): array
    {
        $headers = ['Accept' => 'application/json'];
        $tenant = $this->lokiConfig->getTenant();
        if ($tenant !== '') {
            $headers['X-Scope-OrgID'] = $tenant;
        }
        $authType = $this->lokiConfig->getAuthType();
        if ($authType === LokiConfig::AUTH_BASIC) {
            $headers['Authorization'] = 'Basic ' . base64_encode(
                $this->lokiConfig->getUsername() . ':' . $this->lokiConfig->getPassword()
            );
        } elseif ($authType === LokiConfig::AUTH_BEARER) {
            $headers['Authorization'] = 'Bearer ' . $this->lokiConfig->getToken();
        }
        return $headers;
    }
}

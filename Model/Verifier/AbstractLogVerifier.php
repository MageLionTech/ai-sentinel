<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Verifier;

use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use MageLion\AiSentinel\Api\AutoBlockVerifierInterface;
use MageLion\AiSentinel\Model\Network\CidrMatcher;
use Psr\Log\LoggerInterface;

/**
 * Before an automatic block, counts in a log backend the requests of the address: a forged webhook
 * (if its secret leaked) could otherwise make the module block a legitimate customer. Applies to the
 * alerts of the sources chosen in its config group.
 *
 * Fails closed: if the backend cannot be queried or does not show enough requests, the automatic
 * block is left to a human. While disabled it refuses nothing.
 */
abstract class AbstractLogVerifier implements AutoBlockVerifierInterface
{
    private const TIMEOUT = 10;
    private const CONNECT_TIMEOUT = 5;

    /**
     * @param AbstractVerifierConfig $config
     * @param CidrMatcher $cidrMatcher
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly AbstractVerifierConfig $config,
        private readonly CidrMatcher $cidrMatcher,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * @inheritDoc
     */
    public function supports(array $alert): bool
    {
        return $this->config->isEnabled() && $this->config->appliesToSource($alert['source_code'] ?? null);
    }

    /**
     * @inheritDoc
     */
    public function verify(array $alert, array $subject): ?string
    {
        $backend = $this->getBackendName();
        if (!$this->supports($alert)) {
            return (string)__('%1 verification does not apply to this alert.', $backend);
        }
        $ip = $this->cidrMatcher->normalizeIp((string)($subject['value'] ?? ''));
        if ($ip === null) {
            return (string)__('%1 verification: invalid address.', $backend);
        }
        $configError = $this->getConfigurationError();
        if ($configError !== null) {
            return (string)__(
                '%1 verification is enabled but misconfigured (%2): a human must decide.',
                $backend,
                $configError
            );
        }
        try {
            $count = $this->countRequests($ip);
        } catch (\RuntimeException | GuzzleException $exception) {
            $message = mb_strimwidth((string)strtok($exception->getMessage(), "\n"), 0, 160, '…');
            $this->logger->warning(sprintf(
                'AI Sentinel %s verification of %s (alert %s) failed: %s',
                $backend,
                $ip,
                (string)($alert['alert_id'] ?? '?'),
                $message
            ));
            return (string)__('%1 verification failed (%2): a human must decide.', $backend, $message);
        }
        $minimum = $this->config->getMinRequests();
        if ($count >= $minimum) {
            return null;
        }
        return (string)__(
            '%1 shows only %2 request(s) from %3 in the configured query (minimum %4): the alert may be forged.',
            $backend,
            $count,
            $ip,
            $minimum
        );
    }

    /**
     * Returns the product name of the log backend.
     *
     * @return string Product name shown in messages.
     */
    abstract protected function getBackendName(): string;

    /**
     * Returns what is missing or invalid in the configuration.
     *
     * @return string|null What is missing or invalid in the configuration, null if usable.
     */
    abstract protected function getConfigurationError(): ?string;

    /**
     * Counts the requests of an address in the log backend.
     *
     * @param string $ip Canonical IP (digits, hex letters, dots and colons only).
     * @return int Requests of the address the backend confirms.
     * @throws GuzzleException
     * @throws \RuntimeException
     */
    abstract protected function countRequests(string $ip): int;

    /**
     * Sends an HTTP request and returns the decoded JSON body of a successful answer.
     *
     * @param string $method
     * @param string $url
     * @param array $options Guzzle request options (headers, query, json...).
     * @param bool $verifyTls
     * @return array Decoded JSON body of a 2xx answer.
     * @throws GuzzleException
     * @throws \RuntimeException On a non-2xx status or a non-JSON body.
     */
    protected function requestJson(string $method, string $url, array $options, bool $verifyTls = true): array
    {
        $client = new Client([
            'timeout' => self::TIMEOUT,
            'connect_timeout' => self::CONNECT_TIMEOUT,
            // Never follow a redirect: it would resend the credentials to another host.
            'allow_redirects' => false,
            'http_errors' => false,
            'verify' => $verifyTls,
        ]);
        $response = $client->request($method, $url, $options);
        $status = $response->getStatusCode();
        $body = (string)$response->getBody();
        $decoded = json_decode($body, true);
        if ($status < 200 || $status >= 300) {
            // Elasticsearch / OpenSearch errors are JSON with a reason; Loki answers plain text.
            $detail = is_array($decoded) && is_string($decoded['error']['reason'] ?? null)
                ? $decoded['error']['reason']
                : trim($body);
            throw new \RuntimeException(sprintf('HTTP %d: %s', $status, mb_strimwidth($detail, 0, 200, '…')));
        }
        if (!is_array($decoded)) {
            throw new \RuntimeException('the answer is not JSON');
        }
        return $decoded;
    }
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Source\NewRelic;

use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use MageLion\AiSentinel\Api\AutoBlockVerifierInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Network\CidrMatcher;

/**
 * Before an automatic block, asks New Relic (NerdGraph, NRQL) whether it really sees that traffic
 * from the address: a forged webhook (if its secret leaked) could otherwise make the module block
 * a legitimate customer. Only for alerts of the New Relic source; other sources are not concerned.
 *
 * Fails closed: if New Relic cannot be queried or does not confirm enough requests, the automatic
 * block is left to a human. While disabled it refuses nothing.
 */
class NerdGraphVerifier implements AutoBlockVerifierInterface
{
    private const TIMEOUT = 10;
    private const QUERY = 'query($account: Int!, $nrql: Nrql!) { actor { account(id: $account) { '
        . 'nrql(query: $nrql, timeout: 10) { results } } } }';

    /**
     * @param Config $config
     * @param CidrMatcher $cidrMatcher
     */
    public function __construct(
        private readonly Config $config,
        private readonly CidrMatcher $cidrMatcher
    ) {
    }

    /**
     * @inheritDoc
     */
    public function supports(array $alert): bool
    {
        return $this->config->isNerdGraphVerificationEnabled() && ($alert['source_code'] ?? null) === Source::CODE;
    }

    /**
     * @inheritDoc
     */
    public function verify(array $alert, array $subject): ?string
    {
        if (!$this->supports($alert)) {
            return (string)__('New Relic verification does not apply to this alert.');
        }
        $ip = $this->cidrMatcher->normalizeIp((string)$subject['value']);
        if ($ip === null) {
            return (string)__('New Relic verification: invalid address.');
        }
        if ($this->config->getNerdGraphAccountId() <= 0 || $this->config->getNerdGraphApiKey() === '') {
            return (string)__('New Relic verification is enabled but its account id or API key is missing.');
        }
        try {
            $count = $this->countRequests($ip);
        } catch (\RuntimeException | GuzzleException $exception) {
            $message = mb_strimwidth((string)strtok($exception->getMessage(), "\n"), 0, 160, '…');
            return (string)__('New Relic verification failed (%1): a human must decide.', $message);
        }
        $minimum = $this->config->getNerdGraphMinRequests();
        return $count >= $minimum
            ? null
            : (string)__(
                'New Relic only confirms %1 request(s) from this address (minimum %2): the alert may be forged.',
                $count,
                $minimum
            );
    }

    /**
     * Counts the requests logged in New Relic for the address with the configured NRQL.
     *
     * @param string $ip Canonical IP (safe to quote: digits, hex, dots and colons only).
     * @return int
     * @throws GuzzleException
     * @throws \RuntimeException
     */
    private function countRequests(string $ip): int
    {
        $nrql = str_replace('{ip}', "'" . $ip . "'", $this->config->getNerdGraphNrql());
        $client = new Client(['timeout' => self::TIMEOUT, 'allow_redirects' => false]);
        $response = $client->post($this->config->getNerdGraphEndpoint(), [
            'headers' => ['API-Key' => $this->config->getNerdGraphApiKey(), 'Content-Type' => 'application/json'],
            'json' => [
                'query' => self::QUERY,
                'variables' => ['account' => $this->config->getNerdGraphAccountId(), 'nrql' => $nrql],
            ],
        ]);
        $row = $this->decodeFirstRow((string)$response->getBody());
        // A "count" alias wins; otherwise the only numeric value (a row with several numbers is a
        // FACET or TIMESERIES result, whose first numbers are not the count: refuse it).
        if (isset($row['count']) && is_numeric($row['count'])) {
            return (int)$row['count'];
        }
        $numbers = array_values(array_filter($row, 'is_numeric'));
        if (count($numbers) !== 1) {
            throw new \RuntimeException('the NRQL result must have exactly one number (or a "count" alias)');
        }
        return (int)$numbers[0];
    }

    /**
     * Decodes a NerdGraph answer and returns its first NRQL result row.
     *
     * @param string $json NerdGraph answer.
     * @return array First NRQL result row.
     * @throws \RuntimeException
     */
    private function decodeFirstRow(string $json): array
    {
        $body = json_decode($json, true);
        if (!is_array($body)) {
            throw new \RuntimeException('the answer is not JSON');
        }
        if (!empty($body['errors'])) {
            throw new \RuntimeException(
                mb_strimwidth((string)($body['errors'][0]['message'] ?? 'unknown error'), 0, 200, '…')
            );
        }
        $row = $body['data']['actor']['account']['nrql']['results'][0] ?? null;
        if (!is_array($row)) {
            throw new \RuntimeException('no NRQL results');
        }
        return $row;
    }
}

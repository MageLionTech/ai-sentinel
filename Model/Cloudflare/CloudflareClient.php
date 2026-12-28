<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Cloudflare;

use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Exception\RequestException;
use MageLion\AiSentinel\Exception\BlockBackendException;
use MageLion\AiSentinel\Helper\Config;

/**
 * Minimal Cloudflare API client: only what blocking needs (account IP lists and their items, and the
 * zone's custom WAF rules, to check that one of them uses the list). Adding or removing list items is
 * an asynchronous bulk operation: this client waits for it to finish, so a call returns once the
 * change is live.
 */
class CloudflareClient
{
    private const TIMEOUT = 15;
    private const ITEMS_PER_PAGE = 500;
    private const MAX_ITEM_PAGES = 40;
    private const OPERATION_POLLS = 30;
    private const OPERATION_POLL_INTERVAL_MS = 500;

    /**
     * @param Config $config
     */
    public function __construct(private readonly Config $config)
    {
    }

    /**
     * Tells whether the Cloudflare account id and API token are set.
     *
     * @return bool Whether an account id and an API token are available.
     */
    public function isConfigured(): bool
    {
        return $this->config->getCloudflareAccountId() !== '' && $this->config->getCloudflareApiToken() !== '';
    }

    /**
     * Finds an account IP list by name.
     *
     * @param string $name
     * @return array|null The account list with that name (id, name, kind, num_items...), or null.
     * @throws BlockBackendException
     */
    public function findList(string $name): ?array
    {
        foreach ((array)$this->request('GET', $this->accountPath('/rules/lists'))['result'] as $list) {
            if (is_array($list) && ($list['name'] ?? null) === $name) {
                return $list;
            }
        }
        return null;
    }

    /**
     * Returns every item of an account IP list, following the pagination cursors.
     *
     * @param string $listId
     * @return array[] Every item: id, ip, comment.
     * @throws BlockBackendException
     */
    public function listItems(string $listId): array
    {
        $items = [];
        $cursor = null;
        for ($page = 1; $page <= self::MAX_ITEM_PAGES; $page++) {
            $query = ['per_page' => self::ITEMS_PER_PAGE] + ($cursor === null ? [] : ['cursor' => $cursor]);
            $answer = $this->request(
                'GET',
                $this->accountPath(sprintf('/rules/lists/%s/items', rawurlencode($listId))),
                $query
            );
            array_push($items, ...array_values(array_filter((array)$answer['result'], 'is_array')));
            $cursor = $answer['result_info']['cursors']['after'] ?? null;
            if (!$cursor) {
                break;
            }
        }
        return $items;
    }

    /**
     * Adds an IP to an account list, waits for it to be live and returns its id.
     *
     * @param string $listId
     * @param string $ip IP or CIDR.
     * @param string $comment Carries the module's mark: it identifies the new item.
     * @return string Id of the new item.
     * @throws BlockBackendException
     */
    public function addItem(string $listId, string $ip, string $comment): string
    {
        $answer = $this->request(
            'POST',
            $this->accountPath(sprintf('/rules/lists/%s/items', rawurlencode($listId))),
            [],
            [
                ['ip' => $ip, 'comment' => $comment],
            ]
        );
        $this->waitForOperation((string)($answer['result']['operation_id'] ?? ''));
        foreach ($this->listItems($listId) as $item) {
            if (($item['comment'] ?? null) === $comment) {
                return (string)$item['id'];
            }
        }
        throw new BlockBackendException(__('Cloudflare did not list the new item of %1.', $ip));
    }

    /**
     * Deletes an item from an account list and waits for the change to be live.
     *
     * @param string $listId
     * @param string $itemId
     * @return bool False if the item did not exist anymore.
     * @throws BlockBackendException
     */
    public function deleteItem(string $listId, string $itemId): bool
    {
        $path = $this->accountPath(sprintf('/rules/lists/%s/items', rawurlencode($listId)));
        try {
            $this->request('GET', $path . '/' . rawurlencode($itemId));
        } catch (BlockBackendException $exception) {
            if ($exception->getHttpStatus() === 404) {
                return false;
            }
            throw $exception;
        }
        $answer = $this->request('DELETE', $path, [], ['items' => [['id' => $itemId]]]);
        $this->waitForOperation((string)($answer['result']['operation_id'] ?? ''));
        return true;
    }

    /**
     * Returns the rules of the zone custom WAF ruleset.
     *
     * @param string $zoneId
     * @return array[] Rules of the zone's custom WAF ruleset (expression, action, enabled...); none if it has
     *     no ruleset.
     * @throws BlockBackendException
     */
    public function getCustomFirewallRules(string $zoneId): array
    {
        try {
            $answer = $this->request('GET', $this->customEntrypointPath($zoneId));
        } catch (BlockBackendException $exception) {
            if ($exception->getHttpStatus() === 404) {
                return [];
            }
            throw $exception;
        }
        return array_values(array_filter((array)($answer['result']['rules'] ?? []), 'is_array'));
    }

    /**
     * Returns the zone custom WAF ruleset (entry point of the phase).
     *
     * @param string $zoneId
     * @return array|null Ruleset (id, rules...), or null if the zone has none yet.
     * @throws BlockBackendException
     */
    public function getCustomRuleset(string $zoneId): ?array
    {
        try {
            $answer = $this->request('GET', $this->customEntrypointPath($zoneId));
        } catch (BlockBackendException $exception) {
            if ($exception->getHttpStatus() === 404) {
                return null;
            }
            throw $exception;
        }
        return is_array($answer['result']) ? $answer['result'] : null;
    }

    /**
     * Creates the zone custom WAF ruleset with one rule (only when the zone has none).
     *
     * @param string $zoneId
     * @param array $rule
     * @return void
     * @throws BlockBackendException
     */
    public function createCustomRuleset(string $zoneId, array $rule): void
    {
        $this->request('PUT', $this->customEntrypointPath($zoneId), [], ['rules' => [$rule]]);
    }

    /**
     * Adds a rule at the end of a zone ruleset.
     *
     * @param string $zoneId
     * @param string $rulesetId
     * @param array $rule
     * @return void
     * @throws BlockBackendException
     */
    public function addRulesetRule(string $zoneId, string $rulesetId, array $rule): void
    {
        $this->request('POST', $this->rulesetPath($zoneId, $rulesetId) . '/rules', [], $rule);
    }

    /**
     * Updates a rule of a zone ruleset.
     *
     * @param string $zoneId
     * @param string $rulesetId
     * @param string $ruleId
     * @param array $rule
     * @return void
     * @throws BlockBackendException
     */
    public function updateRulesetRule(string $zoneId, string $rulesetId, string $ruleId, array $rule): void
    {
        $this->request('PATCH', $this->rulesetPath($zoneId, $rulesetId) . '/rules/' . rawurlencode($ruleId), [], $rule);
    }

    /**
     * Deletes a rule of a zone ruleset.
     *
     * @param string $zoneId
     * @param string $rulesetId
     * @param string $ruleId
     * @return void
     * @throws BlockBackendException
     */
    public function deleteRulesetRule(string $zoneId, string $rulesetId, string $ruleId): void
    {
        $this->request('DELETE', $this->rulesetPath($zoneId, $rulesetId) . '/rules/' . rawurlencode($ruleId));
    }

    /**
     * Builds the path of the zone custom WAF entry point.
     *
     * @param string $zoneId
     * @return string
     */
    private function customEntrypointPath(string $zoneId): string
    {
        return sprintf('zones/%s/rulesets/phases/http_request_firewall_custom/entrypoint', rawurlencode($zoneId));
    }

    /**
     * Builds the path of a zone ruleset.
     *
     * @param string $zoneId
     * @param string $rulesetId
     * @return string
     */
    private function rulesetPath(string $zoneId, string $rulesetId): string
    {
        return sprintf('zones/%s/rulesets/%s', rawurlencode($zoneId), rawurlencode($rulesetId));
    }

    /**
     * Waits until an asynchronous list operation finishes.
     *
     * @param string $operationId
     * @return void
     * @throws BlockBackendException When the operation failed or did not finish in time.
     */
    private function waitForOperation(string $operationId): void
    {
        if ($operationId === '') {
            throw new BlockBackendException(__('Cloudflare did not return the id of the list operation.'));
        }
        for ($poll = 0; $poll < self::OPERATION_POLLS; $poll++) {
            $operation = (array)$this->request(
                'GET',
                $this->accountPath('/rules/lists/bulk_operations/' . rawurlencode($operationId))
            )['result'];
            $status = (string)($operation['status'] ?? '');
            if ($status === 'completed') {
                return;
            }
            if ($status === 'failed') {
                throw new BlockBackendException(
                    __('The Cloudflare list operation failed: %1', (string)($operation['error'] ?? '-'))
                );
            }
            usleep(self::OPERATION_POLL_INTERVAL_MS * 1000);
        }
        throw new BlockBackendException(__('The Cloudflare list operation %1 did not finish in time.', $operationId));
    }

    /**
     * Builds an API path under the configured account.
     *
     * @param string $path
     * @return string
     * @throws BlockBackendException
     */
    private function accountPath(string $path): string
    {
        if (!$this->isConfigured()) {
            throw new BlockBackendException(__('The Cloudflare account id or API token is not configured.'));
        }
        return 'accounts/' . rawurlencode($this->config->getCloudflareAccountId()) . $path;
    }

    /**
     * Sends a request to the Cloudflare API and returns the decoded answer.
     *
     * @param string $method
     * @param string $path Relative to the API base URL.
     * @param array $query
     * @param array|null $json JSON body.
     * @return array Decoded answer (result, result_info...).
     * @throws BlockBackendException
     */
    private function request(string $method, string $path, array $query = [], ?array $json = null): array
    {
        $client = new Client([
            'base_uri' => rtrim($this->config->getCloudflareApiBaseUrl(), '/') . '/',
            'timeout' => self::TIMEOUT,
            // Never follow a redirect with the token in the headers.
            'allow_redirects' => false,
        ]);
        $options = array_filter([
            'headers' => [
                'Authorization' => 'Bearer ' . $this->config->getCloudflareApiToken(),
                'Accept' => 'application/json',
            ],
            'query' => $query ?: null,
            'json' => $json,
        ], static fn($option): bool => $option !== null);
        try {
            $response = $client->request($method, $path, $options);
        } catch (RequestException $exception) {
            $status = $exception->hasResponse() ? $exception->getResponse()->getStatusCode() : 0;
            throw (new BlockBackendException(
                __('Cloudflare API error (%1 %2): HTTP %3.', $method, $path, $status ?: 'no answer')
            ))->setHttpStatus($status);
        } catch (GuzzleException $exception) {
            throw new BlockBackendException(
                __('The Cloudflare API could not be reached: %1', $exception->getMessage())
            );
        }
        $body = json_decode((string)$response->getBody(), true);
        if (!is_array($body) || empty($body['success'])) {
            $error = is_array($body) ? (string)($body['errors'][0]['message'] ?? '') : '';
            throw new BlockBackendException(
                __('The Cloudflare API refused %1 %2: %3', $method, $path, $error ?: __('unexpected answer'))
            );
        }
        return $body + ['result' => null];
    }
}

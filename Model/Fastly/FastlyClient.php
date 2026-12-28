<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Fastly;

use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Exception\RequestException;
use MageLion\AiSentinel\Exception\FastlyException;
use MageLion\AiSentinel\Helper\Config;

/**
 * Minimal Fastly API client: only what blocking needs (active version, ACLs and their entries,
 * dictionaries and their items, generated VCL). Own code on purpose: it reads the credentials Fastly_Cdn
 * uses (or its own override) but does not depend on that module's classes, so this module installs
 * anywhere.
 *
 * ACL entries and dictionary items are "versionless": adding or removing one takes effect in seconds
 * and needs no new service version or activation. This client never creates or activates versions.
 */
class FastlyClient
{
    private const TIMEOUT = 15;
    private const ENTRIES_PER_PAGE = 1000;
    private const MAX_ENTRY_PAGES = 20;

    /**
     * @param Config $config
     */
    public function __construct(private readonly Config $config)
    {
    }

    /**
     * Tells whether the Fastly service id and API token are set.
     *
     * @return bool Whether a service id and a token are available.
     */
    public function isConfigured(): bool
    {
        return $this->config->getFastlyServiceId() !== '' && $this->config->getFastlyApiToken() !== '';
    }

    /**
     * Returns the number of the active version of the service.
     *
     * @return int Number of the active version of the service.
     * @throws FastlyException
     */
    public function getActiveVersion(): int
    {
        $details = $this->request('GET', $this->servicePath('/details'));
        $version = (int)($details['active_version']['number'] ?? 0);
        foreach ((array)($details['versions'] ?? []) as $candidate) {
            if ($version === 0 && !empty($candidate['active'])) {
                $version = (int)$candidate['number'];
            }
        }
        if ($version <= 0) {
            throw new FastlyException(__('The Fastly service has no active version.'));
        }
        return $version;
    }

    /**
     * Finds the id of an ACL by name in a service version.
     *
     * @param int $version
     * @param string $name
     * @return string|null ACL id, or null if the ACL does not exist in that version.
     * @throws FastlyException
     */
    public function findAclId(int $version, string $name): ?string
    {
        try {
            $acl = $this->request(
                'GET',
                $this->servicePath(sprintf('/version/%d/acl/%s', $version, rawurlencode($name)))
            );
        } catch (FastlyException $exception) {
            if ($exception->getHttpStatus() === 404) {
                return null;
            }
            throw $exception;
        }
        return isset($acl['id']) ? (string)$acl['id'] : null;
    }

    /**
     * Returns the full VCL Fastly generates for a service version.
     *
     * @param int $version
     * @return string Full VCL Fastly compiles for that version (boilerplate, module VCL and snippets).
     * @throws FastlyException
     */
    public function getGeneratedVcl(int $version): string
    {
        return (string)($this->request(
            'GET',
            $this->servicePath(sprintf('/version/%d/generated_vcl', $version))
        )['content'] ?? '');
    }

    /**
     * Returns every entry of an ACL, page by page.
     *
     * @param string $aclId
     * @return array[] Every entry: id, ip, subnet, negated, comment.
     * @throws FastlyException
     */
    public function listAclEntries(string $aclId): array
    {
        $entries = [];
        for ($page = 1; $page <= self::MAX_ENTRY_PAGES; $page++) {
            $batch = $this->request('GET', $this->servicePath(sprintf(
                '/acl/%s/entries?per_page=%d&page=%d',
                rawurlencode($aclId),
                self::ENTRIES_PER_PAGE,
                $page
            )));
            array_push($entries, ...array_values(array_filter($batch, 'is_array')));
            if (count($batch) < self::ENTRIES_PER_PAGE) {
                break;
            }
        }
        return $entries;
    }

    /**
     * Adds an address or subnet to an ACL and returns the new entry id.
     *
     * @param string $aclId
     * @param string $ip
     * @param int|null $subnet Prefix length, or null for a single address.
     * @param string $comment
     * @return string Id of the new entry.
     * @throws FastlyException
     */
    public function addAclEntry(string $aclId, string $ip, ?int $subnet, string $comment): string
    {
        $form = ['ip' => $ip, 'negated' => '0', 'comment' => $comment];
        if ($subnet !== null) {
            $form['subnet'] = (string)$subnet;
        }
        $entry = $this->request('POST', $this->servicePath(sprintf('/acl/%s/entry', rawurlencode($aclId))), $form);
        if (empty($entry['id'])) {
            throw new FastlyException(__('Fastly did not return the id of the new ACL entry.'));
        }
        return (string)$entry['id'];
    }

    /**
     * Deletes an entry from an ACL.
     *
     * @param string $aclId
     * @param string $entryId
     * @return bool False if the entry did not exist anymore.
     * @throws FastlyException
     */
    public function deleteAclEntry(string $aclId, string $entryId): bool
    {
        try {
            $this->request(
                'DELETE',
                $this->servicePath(sprintf('/acl/%s/entry/%s', rawurlencode($aclId), rawurlencode($entryId)))
            );
        } catch (FastlyException $exception) {
            if ($exception->getHttpStatus() === 404) {
                return false;
            }
            throw $exception;
        }
        return true;
    }

    /**
     * Finds the id of a dictionary by name in a service version.
     *
     * @param int $version
     * @param string $name
     * @return string|null Dictionary id, or null if the dictionary does not exist in that version.
     * @throws FastlyException
     */
    public function findDictionaryId(int $version, string $name): ?string
    {
        try {
            $dictionary = $this->request(
                'GET',
                $this->servicePath(sprintf('/version/%d/dictionary/%s', $version, rawurlencode($name)))
            );
        } catch (FastlyException $exception) {
            if ($exception->getHttpStatus() === 404) {
                return null;
            }
            throw $exception;
        }
        return isset($dictionary['id']) ? (string)$dictionary['id'] : null;
    }

    /**
     * Returns every item of a dictionary, page by page.
     *
     * @param string $dictionaryId
     * @return array[] Every item: item_key, item_value.
     * @throws FastlyException
     */
    public function listDictionaryItems(string $dictionaryId): array
    {
        $items = [];
        for ($page = 1; $page <= self::MAX_ENTRY_PAGES; $page++) {
            $batch = $this->request('GET', $this->servicePath(sprintf(
                '/dictionary/%s/items?per_page=%d&page=%d',
                rawurlencode($dictionaryId),
                self::ENTRIES_PER_PAGE,
                $page
            )));
            array_push($items, ...array_values(array_filter($batch, 'is_array')));
            if (count($batch) < self::ENTRIES_PER_PAGE) {
                break;
            }
        }
        return $items;
    }

    /**
     * Creates or replaces a dictionary item.
     *
     * Keys go in the JSON body (batch endpoint), never in the URL: they contain slashes and spaces (user
     * agents, paths).
     *
     * @param string $dictionaryId
     * @param string $key
     * @param string $value
     * @return void
     * @throws FastlyException
     */
    public function upsertDictionaryItem(string $dictionaryId, string $key, string $value): void
    {
        $this->request(
            'PATCH',
            $this->servicePath(sprintf('/dictionary/%s/items', rawurlencode($dictionaryId))),
            null,
            [
                'items' => [['op' => 'upsert', 'item_key' => $key, 'item_value' => $value]],
            ]
        );
    }

    /**
     * Deletes an item from a dictionary by key.
     *
     * @param string $dictionaryId
     * @param string $key
     * @return void
     * @throws FastlyException
     */
    public function deleteDictionaryItem(string $dictionaryId, string $key): void
    {
        $this->request(
            'PATCH',
            $this->servicePath(sprintf('/dictionary/%s/items', rawurlencode($dictionaryId))),
            null,
            [
                'items' => [['op' => 'delete', 'item_key' => $key]],
            ]
        );
    }

    /**
     * Finds a VCL snippet by name in a service version.
     *
     * @param int $version
     * @param string $name
     * @return array|null Snippet (id, name, type, dynamic...), or null if it does not exist in that version.
     * @throws FastlyException
     */
    public function findSnippet(int $version, string $name): ?array
    {
        try {
            $snippet = $this->request(
                'GET',
                $this->servicePath(sprintf('/version/%d/snippet/%s', $version, rawurlencode($name)))
            );
        } catch (FastlyException $exception) {
            if ($exception->getHttpStatus() === 404) {
                return null;
            }
            throw $exception;
        }
        return isset($snippet['id']) ? $snippet : null;
    }

    /**
     * Returns the current content of a dynamic VCL snippet.
     *
     * @param string $snippetId
     * @return string
     * @throws FastlyException
     */
    public function getDynamicSnippetContent(string $snippetId): string
    {
        return (string)($this->request(
            'GET',
            $this->servicePath(sprintf('/snippet/%s', rawurlencode($snippetId)))
        )['content'] ?? '');
    }

    /**
     * Replaces the content of a dynamic VCL snippet (versionless: applies without a new service version).
     *
     * @param string $snippetId
     * @param string $content
     * @return void
     * @throws FastlyException
     */
    public function updateDynamicSnippet(string $snippetId, string $content): void
    {
        $this->request('PUT', $this->servicePath(sprintf('/snippet/%s', rawurlencode($snippetId))), [
            'content' => $content,
        ]);
    }

    /**
     * Builds an API path under the configured service.
     *
     * @param string $path
     * @return string
     * @throws FastlyException
     */
    private function servicePath(string $path): string
    {
        $serviceId = $this->config->getFastlyServiceId();
        if ($serviceId === '' || $this->config->getFastlyApiToken() === '') {
            throw new FastlyException(__('The Fastly service id or API token is not configured.'));
        }
        return 'service/' . rawurlencode($serviceId) . $path;
    }

    /**
     * Sends a request to the Fastly API and returns the decoded answer.
     *
     * @param string $method
     * @param string $path Relative to the API base URL.
     * @param array|null $form Form fields for POST.
     * @param array|null $json JSON body (batch endpoints).
     * @return array Decoded JSON answer.
     * @throws FastlyException
     */
    private function request(string $method, string $path, ?array $form = null, ?array $json = null): array
    {
        $client = new Client([
            'base_uri' => rtrim($this->config->getFastlyApiBaseUrl(), '/') . '/',
            'timeout' => self::TIMEOUT,
            // Never follow a redirect with the token in the headers.
            'allow_redirects' => false,
        ]);
        $options = array_filter([
            'headers' => ['Fastly-Key' => $this->config->getFastlyApiToken(), 'Accept' => 'application/json'],
            'form_params' => $form,
            'json' => $json,
        ], static fn($option): bool => $option !== null);
        try {
            $response = $client->request($method, $path, $options);
        } catch (RequestException $exception) {
            $status = $exception->hasResponse() ? $exception->getResponse()->getStatusCode() : 0;
            throw (new FastlyException(
                __('Fastly API error (%1 %2): HTTP %3.', $method, strtok($path, '?'), $status ?: 'no answer')
            ))->setHttpStatus($status);
        } catch (GuzzleException $exception) {
            throw new FastlyException(__('The Fastly API could not be reached: %1', $exception->getMessage()));
        }
        $body = json_decode((string)$response->getBody(), true);
        if (!is_array($body)) {
            throw new FastlyException(
                __('The Fastly API returned an answer that is not JSON (%1 %2).', $method, strtok($path, '?'))
            );
        }
        return $body;
    }
}

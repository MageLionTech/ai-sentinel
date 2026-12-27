<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Source\NewRelic;

use MageLion\AiSentinel\Api\EvidenceExtractorInterface;
use MageLion\AiSentinel\Model\Analysis\Evidence;
use MageLion\AiSentinel\Model\Network\CidrMatcher;

/**
 * Reads the New Relic workflow enrichments stored in the alert context. Each enrichment is the
 * JSON of a faceted NRQL query, {"accumulations": ..., "result": [rows]}, each row keyed by facet and
 * aggregate names:
 *  - "ip_profile": per-IP summary (client_ip, reqs, pct404, pctOrigin, ua...);
 *  - "ip_top_urls": URLs per IP (client_ip, status, url, count);
 *  - "top_404_urls" / "errors_by_url": URLs of all the traffic (legacy templates), not per IP;
 *  - "ips": per-IP counts (client_ip, count, pct404).
 * Key names depend on how each query aliases its aggregates, so the usual variants are accepted.
 */
class EvidenceExtractor implements EvidenceExtractorInterface
{
    private const PER_IP_URL_KEYS = ['ip_top_urls'];
    private const GLOBAL_URL_KEYS = ['top_404_urls', 'errors_by_url'];
    private const PROFILE_KEYS = ['ip_profile', 'ips'];

    private const IP_FIELDS = ['client_ip', 'ip', 'facet'];
    private const URL_FIELDS = ['url', 'request_uri', 'uri', 'path'];
    private const COUNT_FIELDS = ['count', 'count(*)', 'hits', 'reqs', 'requests'];
    private const STATUS_FIELDS = ['status', 'status_code'];
    private const REQUESTS_FIELDS = ['reqs', 'requests', 'count', 'count(*)'];
    private const PCT_404_FIELDS = ['pct404', 'pct_404'];
    private const PCT_ORIGIN_FIELDS = ['pctOrigin', 'pct_origin'];
    private const USER_AGENT_FIELDS = ['ua', 'user_agent', 'request_user_agent'];

    /**
     * @param CidrMatcher $cidrMatcher
     */
    public function __construct(private readonly CidrMatcher $cidrMatcher)
    {
    }

    /**
     * @inheritDoc
     */
    public function extract(array $context): Evidence
    {
        return new Evidence($this->extractAllRequests($context), $this->extractAllProfiles($context));
    }

    /**
     * Extracts the requested URLs from the per-IP and the global URL enrichments.
     *
     * @param array $context
     * @return array[]
     */
    private function extractAllRequests(array $context): array
    {
        $requests = [];
        foreach (self::PER_IP_URL_KEYS as $key) {
            array_push($requests, ...$this->extractRequests($context[$key] ?? null, true));
        }
        foreach (self::GLOBAL_URL_KEYS as $key) {
            array_push($requests, ...$this->extractRequests($context[$key] ?? null, false));
        }
        return $requests;
    }

    /**
     * Extracts the per-IP profiles, keeping the first enrichment that describes each IP.
     *
     * @param array $context
     * @return array[]
     */
    private function extractAllProfiles(array $context): array
    {
        $profiles = [];
        foreach (self::PROFILE_KEYS as $key) {
            foreach ($this->extractProfiles($context[$key] ?? null) as $profile) {
                // The first enrichment that describes an IP wins: "ip_profile" is the richer one.
                $profiles[$profile['ip']] ??= $profile;
            }
        }
        return array_values($profiles);
    }

    /**
     * Reads the URL, status and count of each enrichment row.
     *
     * @param mixed $rows
     * @param bool $perIp Whether the rows carry the IP they belong to.
     * @return array<int, array{ip: ?string, url: string, status: ?int, count: int}>
     */
    private function extractRequests(mixed $rows, bool $perIp): array
    {
        $requests = [];
        foreach ($this->rows($rows) as $row) {
            $url = $this->stringField($row, self::URL_FIELDS);
            if ($url === null) {
                continue;
            }
            $ip = $perIp ? $this->ipField($row) : null;
            if ($perIp && $ip === null) {
                continue;
            }
            $status = $this->numberField($row, self::STATUS_FIELDS);
            $requests[] = [
                'ip' => $ip,
                'url' => $url,
                'status' => $status === null ? null : (int)$status,
                'count' => max(1, (int)($this->numberField($row, self::COUNT_FIELDS) ?? 1)),
            ];
        }
        return $requests;
    }

    /**
     * Reads the request count, 404 and origin ratios and user agent of each IP row.
     *
     * @param mixed $rows
     * @return array<int, array{ip: string, requests: ?int, pct_404: ?float, pct_origin: ?float, user_agent: ?string}>
     */
    private function extractProfiles(mixed $rows): array
    {
        $profiles = [];
        foreach ($this->rows($rows) as $row) {
            $ip = $this->ipField($row);
            if ($ip === null) {
                continue;
            }
            $requests = $this->numberField($row, self::REQUESTS_FIELDS);
            $userAgent = null;
            foreach (self::USER_AGENT_FIELDS as $field) {
                if (array_key_exists($field, $row) && (is_string($row[$field]) || $row[$field] === null)) {
                    // An IP that sent no user agent at all shows up as an empty (or null) value.
                    $userAgent = trim((string)$row[$field]);
                    break;
                }
            }
            $profiles[] = [
                'ip' => $ip,
                'requests' => $requests === null ? null : (int)$requests,
                'pct_404' => $this->numberField($row, self::PCT_404_FIELDS),
                'pct_origin' => $this->numberField($row, self::PCT_ORIGIN_FIELDS),
                'user_agent' => $userAgent,
            ];
        }
        return $profiles;
    }

    /**
     * Returns the enrichment rows, unwrapping the workflow "result" list.
     *
     * @param mixed $rows
     * @return array[] Only the rows that are arrays.
     */
    private function rows(mixed $rows): array
    {
        if (!is_array($rows)) {
            return [];
        }
        // Workflow enrichments arrive as {"accumulations": {...}, "result": [rows]} (checked with a real
        // issue on 30/09/2026); a plain list of rows is accepted too.
        if (isset($rows['result']) && is_array($rows['result'])) {
            $rows = $rows['result'];
        }
        return array_values(array_filter($rows, static fn($row): bool => is_array($row) && !array_is_list($row)));
    }

    /**
     * Returns the first valid IP of the row's IP fields.
     *
     * @param array $row
     * @return string|null Canonical IP.
     */
    private function ipField(array $row): ?string
    {
        foreach (self::IP_FIELDS as $field) {
            $value = $row[$field] ?? null;
            // A multi-facet query renders "facet" as a list; the IP is then its first element.
            if (is_array($value)) {
                $value = $value[0] ?? null;
            }
            if (is_string($value) && ($ip = $this->cidrMatcher->normalizeIp(trim($value))) !== null) {
                return $ip;
            }
        }
        return null;
    }

    /**
     * Returns the first non-empty string among the row's fields.
     *
     * @param array $row
     * @param string[] $fields
     * @return string|null
     */
    private function stringField(array $row, array $fields): ?string
    {
        foreach ($fields as $field) {
            if (isset($row[$field]) && is_string($row[$field]) && trim($row[$field]) !== '') {
                return trim($row[$field]);
            }
        }
        return null;
    }

    /**
     * Returns the first numeric value among the row's fields.
     *
     * @param array $row
     * @param string[] $fields
     * @return float|null
     */
    private function numberField(array $row, array $fields): ?float
    {
        foreach ($fields as $field) {
            if (isset($row[$field]) && is_numeric($row[$field])) {
                return (float)$row[$field];
            }
        }
        return null;
    }
}

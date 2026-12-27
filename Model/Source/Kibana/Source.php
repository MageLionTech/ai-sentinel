<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Source\Kibana;

use MageLion\AiSentinel\Api\Data\NormalizedAlertInterface;
use MageLion\AiSentinel\Api\InboundSourceInterface;
use MageLion\AiSentinel\Exception\InvalidPayloadException;
use MageLion\AiSentinel\Model\Network\CidrMatcher;
use MageLion\AiSentinel\Model\Source\NewRelic\Source as SchemaReader;
use MageLion\AiSentinel\Model\Source\NewRelic\SourceFactory as SchemaReaderFactory;

/**
 * Kibana alerting rule action through a Webhook connector, action frequency "for each alert". The body
 * is a Mustache template; the documented one sends the rule and alert variables plus the whole rule
 * "context" (for the Elasticsearch query rule: hits, value, conditions, title, message, link...):
 *
 *   {"rule":{"id":"{{rule.id}}","name":"{{rule.name}}","tags":"{{rule.tags.asJSON}}","url":"{{rule.url}}"},
 *    "alert":{"id":"{{alert.id}}","uuid":"{{alert.uuid}}","actionGroup":"{{alert.actionGroup}}",...},
 *    "date":"{{date}}","context":"{{context}}"}
 *
 * The webhook body escapes every variable as a JSON string value, so objects and arrays arrive as JSON
 * strings; with triple braces ({{{context}}}) they arrive as objects. Both are accepted. Documents are
 * read with ECS names (client.ip, url.original, http.response.status_code, user_agent.original), nested
 * or dotted, and the usual flat names.
 *
 * The payload is translated into the documented generic schema and read by the same reader as the
 * generic source; the "ip_profile" / "ip_top_urls" rows built from the hits feed the generic evidence
 * extractor. One Kibana alert (alert.uuid, stable until it recovers) is one alert of the module.
 */
class Source implements InboundSourceInterface
{
    public const CODE = 'kibana';

    private const LABEL = 'Kibana';
    private const RECOVERED_ACTION_GROUP = 'recovered';
    private const MAX_HITS = 500;
    private const MAX_JSON_DEPTH = 32;
    private const ID_SEGMENT_PATTERN = '/^[A-Za-z0-9._-]{1,48}$/';
    private const ID_HASH_LENGTH = 16;
    private const PRIORITY_TAG_PATTERN = '/^(?:priority|severity)[:=]\s*/';
    private const PRIORITY_MAP = [
        'critical' => 'CRITICAL',
        'high' => 'HIGH',
        'error' => 'HIGH',
        'medium' => 'MEDIUM',
        'warning' => 'MEDIUM',
        'low' => 'LOW',
        'info' => 'LOW',
    ];

    private const IP_FIELDS = ['client.ip', 'source.ip', 'client_ip', 'clientip', 'remote_addr', 'ip'];
    private const URL_FIELDS = ['url.original', 'url.path', 'request_uri', 'uri', 'url', 'path'];
    private const STATUS_FIELDS = ['http.response.status_code', 'status_code', 'status', 'response'];
    private const USER_AGENT_FIELDS = ['user_agent.original', 'user_agent', 'http_user_agent', 'useragent', 'agent'];
    private const JA3_FIELDS = ['tls.client.ja3', 'ja3_fingerprint', 'ja3'];
    private const JA4_FIELDS = ['tls.client.ja4', 'ja4_fingerprint', 'ja4'];

    /** @var SchemaReader|null Created on first use, with this source's code. */
    private ?SchemaReader $reader = null;

    /**
     * @param SchemaReaderFactory $readerFactory
     * @param CidrMatcher $cidrMatcher
     */
    public function __construct(
        private readonly SchemaReaderFactory $readerFactory,
        private readonly CidrMatcher $cidrMatcher
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return self::CODE;
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return self::LABEL;
    }

    /**
     * @inheritDoc
     */
    public function normalize(array $payload): NormalizedAlertInterface
    {
        $rule = $this->map($payload['rule'] ?? null);
        $alert = $this->map($payload['alert'] ?? null);
        $context = $this->map($payload['context'] ?? null);
        $ruleId = $this->string($rule['id'] ?? null);
        $ruleName = $this->string($rule['name'] ?? null);
        $alertIp = $this->ip($alert['id'] ?? null);
        $state = $this->resolveState($payload, $alert);
        $date = $this->string($payload['date'] ?? null);
        $documents = $this->readDocuments($context['hits'] ?? null);
        $isClosed = $state === NormalizedAlertInterface::STATE_CLOSED;

        return $this->getReader()->normalize([
            'issue_id' => $this->buildIssueId($ruleId, $alert),
            'state' => $state,
            'priority' => $this->resolvePriority($rule['tags'] ?? null),
            'title' => $this->string($context['title'] ?? null) ?? $ruleName,
            'condition' => $ruleName,
            'condition_id' => $ruleId,
            'issue_url' => $this->resolveUrl([$context['link'] ?? null, $rule['url'] ?? null]),
            // "date" is when the action ran: the opening for an active alert, the closing for a recovered one.
            'opened_at' => $isClosed ? null : $date,
            'updated_at' => $isClosed ? $date : null,
            'client_ip' => array_values(array_unique(array_filter(
                [$alertIp, ...array_column($documents, 'ip')],
                static fn(?string $ip): bool => $ip !== null
            ))),
            'user_agent' => $this->distinct($documents, 'user_agent'),
            'ja3_fingerprint' => $this->distinct($documents, 'ja3'),
            'ja4_fingerprint' => $this->distinct($documents, 'ja4'),
            'ip_profile' => $this->buildIpProfile($documents, $alertIp, $context['value'] ?? null),
            'ip_top_urls' => $this->buildIpTopUrls($documents),
            'trigger' => $this->string($context['reason'] ?? null) ?? $this->string($context['message'] ?? null),
        ]);
    }

    /**
     * Returns the schema reader of this source, created on first use.
     *
     * @return SchemaReader The generic schema reader, registered under this source's code.
     */
    private function getReader(): SchemaReader
    {
        return $this->reader ??= $this->readerFactory->create(['code' => self::CODE, 'label' => self::LABEL]);
    }

    /**
     * Builds the stable issue id from the rule id and the alert uuid or id.
     *
     * @param string|null $ruleId
     * @param array $alert
     * @return string "kibana:<rule id>:<alert uuid or id>"; segments outside the id pattern are hashed.
     * @throws InvalidPayloadException
     */
    private function buildIssueId(?string $ruleId, array $alert): string
    {
        $alertKey = $this->string($alert['uuid'] ?? null) ?? $this->string($alert['id'] ?? null);
        if ($ruleId === null || $alertKey === null) {
            throw new InvalidPayloadException(
                __('Kibana payload without "rule.id" or "alert.uuid": use the documented body in a per-alert action.')
            );
        }
        return self::CODE . ':' . $this->idSegment($ruleId) . ':' . $this->idSegment($alertKey);
    }

    /**
     * Returns the value as an id segment, hashed when it does not match the id pattern.
     *
     * @param string $value
     * @return string
     */
    private function idSegment(string $value): string
    {
        return preg_match(self::ID_SEGMENT_PATTERN, $value)
            ? $value
            : substr(hash('sha256', $value), 0, self::ID_HASH_LENGTH);
    }

    /**
     * Resolves the alert state from the explicit state or the action group.
     *
     * @param array $payload
     * @param array $alert
     * @return string|null An explicit "state" wins (the reader validates it); null when nothing says it.
     */
    private function resolveState(array $payload, array $alert): ?string
    {
        $explicit = $this->string($payload['state'] ?? null);
        if ($explicit !== null) {
            return $explicit;
        }
        $actionGroup = $this->string($alert['actionGroup'] ?? null);
        if ($actionGroup === null) {
            return null;
        }
        return strtolower($actionGroup) === self::RECOVERED_ACTION_GROUP
            ? NormalizedAlertInterface::STATE_CLOSED
            : NormalizedAlertInterface::STATE_OPEN;
    }

    /**
     * Resolves the priority from the rule tags.
     *
     * @param mixed $tags List of rule tags, or its JSON.
     * @return string|null From the first tag naming a priority ("critical", "priority:high"...).
     */
    private function resolvePriority(mixed $tags): ?string
    {
        foreach ($this->decode($tags) as $tag) {
            if (!is_string($tag)) {
                continue;
            }
            $name = (string)preg_replace(self::PRIORITY_TAG_PATTERN, '', strtolower(trim($tag)));
            if (isset(self::PRIORITY_MAP[$name])) {
                return self::PRIORITY_MAP[$name];
            }
        }
        return null;
    }

    /**
     * Returns the first http(s) URL among the candidates.
     *
     * @param array $candidates
     * @return string|null The first http(s) URL.
     */
    private function resolveUrl(array $candidates): ?string
    {
        foreach ($candidates as $candidate) {
            $url = $this->string($candidate);
            if ($url !== null && preg_match('#^https?://#i', $url)) {
                return $url;
            }
        }
        return null;
    }

    /**
     * Reads the relevant fields of the Elasticsearch hits.
     *
     * @param mixed $hits List of Elasticsearch hits, or its JSON.
     * @return array<int, array{ip: ?string, url: ?string, status: ?int, user_agent: ?string, ja3: ?string,
     *     ja4: ?string}>
     */
    private function readDocuments(mixed $hits): array
    {
        $documents = [];
        foreach (array_slice($this->decode($hits), 0, self::MAX_HITS) as $hit) {
            if (!is_array($hit)) {
                continue;
            }
            $sources = array_filter(
                [$hit['_source'] ?? null, $hit['fields'] ?? null, $hit],
                static fn(mixed $source): bool => is_array($source)
            );
            $status = $this->field($sources, self::STATUS_FIELDS);
            $documents[] = [
                'ip' => $this->ip($this->field($sources, self::IP_FIELDS)),
                'url' => $this->field($sources, self::URL_FIELDS),
                'status' => $status !== null && ctype_digit($status) ? (int)$status : null,
                'user_agent' => $this->field($sources, self::USER_AGENT_FIELDS),
                'ja3' => $this->field($sources, self::JA3_FIELDS),
                'ja4' => $this->field($sources, self::JA4_FIELDS),
            ];
        }
        return $documents;
    }

    /**
     * Per-IP rows {client_ip, reqs, ua}: "reqs" is the number of hits of the IP, or the rule's
     * "context.value" for the IP the alert is about (a rule grouped by client IP counts all its documents,
     * while "hits" is only a sample).
     *
     * @param array[] $documents
     * @param string|null $alertIp
     * @param mixed $value
     * @return array[]
     */
    private function buildIpProfile(array $documents, ?string $alertIp, mixed $value): array
    {
        $rows = [];
        foreach ($documents as $document) {
            if ($document['ip'] === null) {
                continue;
            }
            $row = $rows[$document['ip']] ?? ['client_ip' => $document['ip'], 'reqs' => 0];
            $row['reqs']++;
            if ($document['user_agent'] !== null) {
                $row['ua'] ??= $document['user_agent'];
            }
            $rows[$document['ip']] = $row;
        }
        // A recovered alert reports the value that no longer meets the condition (usually 0): not a count to keep.
        if ($alertIp !== null && is_numeric($value) && $value > 0) {
            $rows[$alertIp] = ['client_ip' => $alertIp, 'reqs' => (int)$value] + ($rows[$alertIp] ?? []);
        }
        return array_values($rows);
    }

    /**
     * Rows {client_ip, url, status, count}, one per IP, URL and status, most requested first.
     *
     * @param array[] $documents
     * @return array[]
     */
    private function buildIpTopUrls(array $documents): array
    {
        $rows = [];
        foreach ($documents as $document) {
            if ($document['ip'] === null || $document['url'] === null) {
                continue;
            }
            $key = $document['ip'] . ' ' . $document['url'] . ' ' . $document['status'];
            $rows[$key] ??= [
                'client_ip' => $document['ip'],
                'url' => $document['url'],
                'status' => $document['status'],
                'count' => 0,
            ];
            $rows[$key]['count']++;
        }
        usort($rows, static fn(array $a, array $b): int => $b['count'] <=> $a['count']);
        return $rows;
    }

    /**
     * Returns the distinct non-null values of a document field.
     *
     * @param array[] $documents
     * @param string $key
     * @return string[]
     */
    private function distinct(array $documents, string $key): array
    {
        return array_values(array_unique(array_filter(
            array_column($documents, $key),
            static fn(?string $value): bool => $value !== null
        )));
    }

    /**
     * Returns the first non-empty value of the fields in the document sources.
     *
     * @param array[] $sources The document "_source", its "fields" and the hit itself, by preference.
     * @param string[] $fields Field names, by preference; dotted (ECS) names match nested or flat keys.
     * @return string|null
     */
    private function field(array $sources, array $fields): ?string
    {
        foreach ($fields as $field) {
            foreach ($sources as $source) {
                $value = $this->string($this->path($source, explode('.', $field)));
                if ($value !== null) {
                    return $value;
                }
            }
        }
        return null;
    }

    /**
     * Returns the value at a dotted path of a nested array.
     *
     * @param array $node
     * @param string[] $segments
     * @return mixed The value at the path, whether stored as {"a": {"b": x}}, {"a.b": x} or a mix of both.
     */
    private function path(array $node, array $segments): mixed
    {
        for ($length = count($segments); $length > 0; $length--) {
            $key = implode('.', array_slice($segments, 0, $length));
            if (!array_key_exists($key, $node)) {
                continue;
            }
            $rest = array_slice($segments, $length);
            if ($rest === []) {
                return $node[$key];
            }
            if (is_array($node[$key])) {
                $value = $this->path($node[$key], $rest);
                if ($value !== null) {
                    return $value;
                }
            }
        }
        return null;
    }

    /**
     * Returns the value as a canonical IP, or null when it is not one.
     *
     * @param mixed $value
     * @return string|null Canonical IP.
     */
    private function ip(mixed $value): ?string
    {
        $string = $this->string($value);
        return $string === null ? null : $this->cidrMatcher->normalizeIp($string);
    }

    /**
     * Returns the value as a trimmed non-empty string, or null.
     *
     * @param mixed $value Scalar, or a list whose first element is one ("fields" of a hit are lists).
     * @return string|null Trimmed, non-empty.
     */
    private function string(mixed $value): ?string
    {
        if (is_array($value) && array_is_list($value)) {
            $value = $value[0] ?? null;
        }
        if (!is_scalar($value) || is_bool($value)) {
            return null;
        }
        $string = trim((string)$value);
        return $string === '' ? null : $string;
    }

    /**
     * Returns the value as an associative array.
     *
     * @param mixed $value
     * @return array The object, decoded when it arrived as a JSON string; empty otherwise.
     */
    private function map(mixed $value): array
    {
        $decoded = $this->decode($value);
        return array_is_list($decoded) ? [] : $decoded;
    }

    /**
     * Returns the value as an array, decoding it from JSON when needed.
     *
     * @param mixed $value
     * @return array The array, decoded when it arrived as JSON; empty for anything else.
     */
    private function decode(mixed $value): array
    {
        if (is_string($value)) {
            $value = json_decode($value, true, self::MAX_JSON_DEPTH);
        }
        return is_array($value) ? $value : [];
    }
}

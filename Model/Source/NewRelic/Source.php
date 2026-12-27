<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Source\NewRelic;

use MageLion\AiSentinel\Api\Data\NormalizedAlertInterface;
use MageLion\AiSentinel\Api\Data\SubjectInterface;
use MageLion\AiSentinel\Api\InboundSourceInterface;
use MageLion\AiSentinel\Exception\InvalidPayloadException;
use MageLion\AiSentinel\Model\Data\NormalizedAlert;
use MageLion\AiSentinel\Model\Data\Subject;
use MageLion\AiSentinel\Model\Network\CidrMatcher;
use MageLion\AiSentinel\Model\Payload\Sanitizer;

/**
 * New Relic workflow webhook. The body is whatever the workflow's payload template renders, so this
 * reads it defensively. Observed in real notifications:
 *  - the same field arrives as a list or as a plain string ("client_ip": ["1.2.3.4"] vs "1.2.3.4"),
 *    depending on how many values the issue accumulated;
 *  - an empty value is rendered as the literal string "N/A";
 *  - one issue can list several IPs (and a "closed" notification can list IPs that the "open" one
 *    did not, when they were accumulated into an already open issue);
 *  - "opened_at" / "updated_at" are epoch milliseconds as a string; "priority" is CRITICAL / HIGH / MEDIUM / LOW.
 *
 * "state" is required: acting on a closed issue as if it were open is exactly what must never
 * happen, so a payload that does not say which one it is gets rejected rather than guessed.
 *
 * The same reader, registered under the code "generic", is the documented JSON schema any other
 * tool (Elastic, Grafana, Datadog...) can send with its own webhook templating.
 */
class Source implements InboundSourceInterface
{
    public const CODE = 'newrelic';

    private const EMPTY_MARKER = 'N/A';
    private const MAX_SUBJECTS_PER_TYPE = 100;
    private const MAX_USER_AGENT_LENGTH = 512;
    private const EXTERNAL_ID_PATTERN = '/^[A-Za-z0-9._:-]{1,128}$/';
    private const ISSUE_URL_ID_PATTERN = '#/issues/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})#i';
    private const JA3_PATTERN = '/^[0-9a-f]{32}$/';
    private const JA4_PATTERN = '/^[a-z0-9_]{10,64}$/';
    private const PRIORITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
    /**
     * New Relic states, plus the usual ones of other tools for the generic source (Grafana
     * "firing"/"resolved", Elastic "active"/"recovered"...).
     */
    private const CLOSED_STATES = ['CLOSED', 'RESOLVED', 'RECOVERED', 'OK'];
    private const OPEN_STATES = [
        'CREATED',
        'ACTIVATED',
        'ACKNOWLEDGED',
        'OPEN',
        'FIRING',
        'ACTIVE',
        'TRIGGERED',
        'ALERT',
    ];

    /**
     * Payload keys copied (sanitized) into the alert context: the workflow enrichments and anything
     * else useful to analyse the traffic. Unknown keys are ignored.
     */
    private const CONTEXT_KEYS = [
        'trigger',
        'policy',
        'ip_profile',
        'ip_top_urls',
        'top_404_urls',
        'errors_by_status',
        'errors_by_url',
        'ips',
        'user_agents',
        'workflow',
    ];

    /**
     * Field names of New Relic's DEFAULT webhook template => names of the documented template. The
     * default template works (identification, state, priority, IPs) but has no enrichments, so the
     * rules find no evidence: the documented template is the recommended one.
     */
    private const DEFAULT_TEMPLATE_ALIASES = [
        'id' => 'issue_id',
        'issueUrl' => 'issue_url',
        'alertConditionNames' => 'condition',
        'alertPolicyNames' => 'policy',
        'createdAt' => 'opened_at',
        'updatedAt' => 'updated_at',
        'workflowName' => 'workflow',
    ];

    /**
     * @param CidrMatcher $cidrMatcher
     * @param Sanitizer $sanitizer
     * @param string $code Registered code; the same reader serves the generic source ("generic").
     * @param string $label
     */
    public function __construct(
        private readonly CidrMatcher $cidrMatcher,
        private readonly Sanitizer $sanitizer,
        private readonly string $code = self::CODE,
        private readonly string $label = 'New Relic'
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return $this->code;
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return $this->label;
    }

    /**
     * @inheritDoc
     */
    public function normalize(array $payload): NormalizedAlertInterface
    {
        $payload = $this->applyDefaultTemplateAliases($payload);
        // Missing optional fields read as null below.
        $payload += array_fill_keys(
            ['condition', 'title', 'condition_id', 'priority', 'issue_url', 'opened_at', 'updated_at'],
            null
        );
        $invalidValues = 0;
        $subjects = $this->collectSubjects($payload, $invalidValues);
        $context = $this->buildContext($payload);
        if ($invalidValues > 0) {
            $context['invalid_subject_values'] = $invalidValues;
        }

        $conditionName = $this->firstString($payload['condition'], 255);
        $state = $this->resolveState($payload);
        return new NormalizedAlert(
            sourceCode: $this->code,
            externalId: $this->resolveExternalId($payload),
            state: $state,
            title: $this->firstString($payload['title'], 512) ?? $conditionName,
            conditionName: $conditionName,
            conditionRef: $this->firstString($payload['condition_id'], 64),
            sourcePriority: $this->resolvePriority($payload['priority']),
            sourceUrl: $this->resolveUrl($payload['issue_url']),
            openedAt: $this->resolveTimestamp($payload['opened_at']),
            subjects: $subjects,
            context: $context,
            closedAt: $this->resolveClosedAt($payload, $state)
        );
    }

    /**
     * Returns when the issue closed, only for a closed notification.
     *
     * @param array $payload
     * @param string $state
     * @return string|null On a "closed" notification, "updated_at" is when the issue closed.
     */
    private function resolveClosedAt(array $payload, string $state): ?string
    {
        return $state === NormalizedAlertInterface::STATE_CLOSED
            ? $this->resolveTimestamp($payload['updated_at'] ?? null)
            : null;
    }

    /**
     * Maps New Relic's default template onto the documented field names (documented names win when
     * both are present). Its IPs come in "impactedEntities", as the facet value followed by "_"
     * ("192.0.2.10_"); entities that are not addresses are ignored.
     *
     * @param array $payload
     * @return array
     */
    private function applyDefaultTemplateAliases(array $payload): array
    {
        foreach (self::DEFAULT_TEMPLATE_ALIASES as $alias => $field) {
            if (!array_key_exists($field, $payload) && array_key_exists($alias, $payload)) {
                $payload[$field] = $payload[$alias];
            }
        }
        if (!array_key_exists('client_ip', $payload) && isset($payload['impactedEntities'])) {
            $ips = [];
            foreach ($this->valueList($payload['impactedEntities']) as $entity) {
                $ip = $this->cidrMatcher->normalizeIp(rtrim($entity, '_ '));
                if ($ip !== null) {
                    $ips[] = $ip;
                }
            }
            $payload['client_ip'] = $ips;
        }
        return $payload;
    }

    /**
     * Collects the IP, JA3, JA4 and user agent subjects of the payload.
     *
     * @param array $payload
     * @param int $invalidValues Incremented per value that is present but malformed.
     * @return SubjectInterface[]
     */
    private function collectSubjects(array $payload, int &$invalidValues): array
    {
        return array_merge(
            $this->collectIps($payload['client_ip'] ?? null, $invalidValues),
            $this->collectPattern(
                $payload['ja3_fingerprint'] ?? null,
                SubjectInterface::TYPE_JA3,
                self::JA3_PATTERN,
                $invalidValues
            ),
            $this->collectPattern(
                $payload['ja4_fingerprint'] ?? null,
                SubjectInterface::TYPE_JA4,
                self::JA4_PATTERN,
                $invalidValues
            ),
            $this->collectUserAgents($payload['user_agent'] ?? null)
        );
    }

    /**
     * Copies the sanitized, non-empty context keys of the payload.
     *
     * @param array $payload
     * @return array
     */
    private function buildContext(array $payload): array
    {
        $context = [];
        foreach (self::CONTEXT_KEYS as $key) {
            // An enrichment with no data is rendered as "" (or "N/A"): nothing to keep.
            if (isset($payload[$key]) && $payload[$key] !== '' && !$this->isEmptyMarker($payload[$key])) {
                $context[$key] = $this->sanitizer->sanitize($payload[$key]);
            }
        }
        return $context;
    }

    /**
     * Returns the issue id, from "issue_id" or else from the issue link.
     *
     * @param array $payload
     * @return string
     * @throws InvalidPayloadException
     */
    private function resolveExternalId(array $payload): string
    {
        $issueId = $this->firstString($payload['issue_id'] ?? null, 128);
        if ($issueId !== null && preg_match(self::EXTERNAL_ID_PATTERN, $issueId)) {
            return $issueId;
        }
        // Templates without "issue_id" still carry the issue link, which contains it.
        $url = $this->firstString($payload['issue_url'] ?? null, 2048);
        if ($url !== null && preg_match(self::ISSUE_URL_ID_PATTERN, $url, $matches)) {
            return strtolower($matches[1]);
        }
        throw new InvalidPayloadException(
            __('The payload has no issue id ("issue_id" or an "issue_url" containing it).')
        );
    }

    /**
     * Maps the payload state to an open or closed alert state.
     *
     * @param array $payload
     * @return string
     * @throws InvalidPayloadException
     */
    private function resolveState(array $payload): string
    {
        $state = strtoupper((string)$this->firstString($payload['state'] ?? null, 32));
        if (in_array($state, self::CLOSED_STATES, true)) {
            return NormalizedAlertInterface::STATE_CLOSED;
        }
        if (in_array($state, self::OPEN_STATES, true)) {
            return NormalizedAlertInterface::STATE_OPEN;
        }
        throw new InvalidPayloadException(__(
            'The payload has no recognizable issue "state" (expected one of: %1).',
            implode(', ', array_merge(self::OPEN_STATES, self::CLOSED_STATES))
        ));
    }

    /**
     * Returns the priority when it is one of the known New Relic priorities.
     *
     * @param mixed $value
     * @return string|null
     */
    private function resolvePriority(mixed $value): ?string
    {
        $priority = strtoupper((string)$this->firstString($value, 32));
        return in_array($priority, self::PRIORITIES, true) ? $priority : null;
    }

    /**
     * Returns the issue link when it is a valid http(s) URL.
     *
     * @param mixed $value
     * @return string|null Only http(s) links are kept, so the admin never renders another scheme as a link.
     */
    private function resolveUrl(mixed $value): ?string
    {
        $url = $this->firstString($value, 1024);
        if ($url === null || !preg_match('#^https?://#i', $url) || filter_var($url, FILTER_VALIDATE_URL) === false) {
            return null;
        }
        return $url;
    }

    /**
     * Converts an epoch or date string to a UTC timestamp within the storable range.
     *
     * @param mixed $value Epoch seconds/milliseconds or any date string.
     * @return string|null "Y-m-d H:i:s" UTC.
     */
    private function resolveTimestamp(mixed $value): ?string
    {
        $raw = $this->firstString($value, 64);
        if ($raw === null) {
            return null;
        }
        if (ctype_digit($raw)) {
            $seconds = (int)$raw;
            // 1e11 seconds is year 5138: anything above is milliseconds.
            if ($seconds > 100000000000) {
                $seconds = intdiv($seconds, 1000);
            }
        } else {
            $seconds = strtotime($raw);
            if ($seconds === false) {
                return null;
            }
        }
        // Outside the TIMESTAMP range (or clearly bogus): the row could not be stored, so ignore the value.
        if ($seconds < 946684800 || $seconds > 2147483647) {
            return null;
        }
        return gmdate('Y-m-d H:i:s', $seconds);
    }

    /**
     * Collects the distinct valid IPs of the value.
     *
     * @param mixed $value
     * @param int $invalidValues Incremented per value that is present but not an IP.
     * @return SubjectInterface[]
     */
    private function collectIps(mixed $value, int &$invalidValues): array
    {
        $subjects = [];
        foreach ($this->valueList($value) as $candidate) {
            $ip = $this->cidrMatcher->normalizeIp($candidate);
            if ($ip === null) {
                $invalidValues++;
                continue;
            }
            $subjects[$ip] = new Subject(SubjectInterface::TYPE_IP, $ip);
        }
        return array_slice(array_values($subjects), 0, self::MAX_SUBJECTS_PER_TYPE);
    }

    /**
     * Collects the distinct values matching the pattern as subjects of the given type.
     *
     * @param mixed $value
     * @param string $type
     * @param string $pattern Matched against the lowercase value.
     * @param int $invalidValues
     * @return SubjectInterface[]
     */
    private function collectPattern(mixed $value, string $type, string $pattern, int &$invalidValues): array
    {
        $subjects = [];
        foreach ($this->valueList($value) as $candidate) {
            $normalized = strtolower(trim($candidate));
            if (!preg_match($pattern, $normalized)) {
                $invalidValues++;
                continue;
            }
            $subjects[$normalized] = new Subject($type, $normalized);
        }
        return array_slice(array_values($subjects), 0, self::MAX_SUBJECTS_PER_TYPE);
    }

    /**
     * Collects the distinct sanitized user agents of the value.
     *
     * @param mixed $value
     * @return SubjectInterface[]
     */
    private function collectUserAgents(mixed $value): array
    {
        $subjects = [];
        foreach ($this->valueList($value) as $candidate) {
            $userAgent = $this->sanitizer->sanitizeString($candidate, self::MAX_USER_AGENT_LENGTH);
            if ($userAgent !== '') {
                $subjects[$userAgent] = new Subject(SubjectInterface::TYPE_USER_AGENT, $userAgent);
            }
        }
        return array_slice(array_values($subjects), 0, self::MAX_SUBJECTS_PER_TYPE);
    }

    /**
     * Returns the value as a list of non-empty strings.
     *
     * @param mixed $value String, list of scalars, "N/A" or null.
     * @return string[] Non-empty string values; "N/A" and non-scalars dropped.
     */
    private function valueList(mixed $value): array
    {
        $items = is_array($value) ? $value : [$value];
        $result = [];
        foreach ($items as $item) {
            if (!is_scalar($item) || is_bool($item)) {
                continue;
            }
            $string = trim((string)$item);
            if ($string !== '' && !$this->isEmptyMarker($string)) {
                $result[] = $string;
            }
        }
        return $result;
    }

    /**
     * Returns the first value of the list, sanitized and truncated.
     *
     * @param mixed $value
     * @param int $maxLength
     * @return string|null
     */
    private function firstString(mixed $value, int $maxLength): ?string
    {
        $first = $this->valueList($value)[0] ?? null;
        if ($first === null) {
            return null;
        }
        $clean = $this->sanitizer->sanitizeString($first, $maxLength);
        return $clean === '' ? null : $clean;
    }

    /**
     * Tells whether the value is the "N/A" empty marker.
     *
     * @param mixed $value
     * @return bool
     */
    private function isEmptyMarker(mixed $value): bool
    {
        return is_string($value) && strtoupper(trim($value)) === self::EMPTY_MARKER;
    }
}

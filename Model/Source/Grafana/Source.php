<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Source\Grafana;

use MageLion\AiSentinel\Api\Data\NormalizedAlertInterface;
use MageLion\AiSentinel\Api\InboundSourceInterface;
use MageLion\AiSentinel\Exception\InvalidPayloadException;
use MageLion\AiSentinel\Model\Data\NormalizedAlert;
use MageLion\AiSentinel\Model\Network\CidrMatcher;
use MageLion\AiSentinel\Model\Source\NewRelic\Source as SchemaReader;
use MageLion\AiSentinel\Model\Source\NewRelic\SourceFactory as SchemaReaderFactory;

/**
 * Grafana Alerting contact point of type "webhook" with its NATIVE body (no custom payload template):
 * {receiver, status, groupKey, groupLabels, commonLabels, commonAnnotations, alerts: [{status, labels,
 * annotations, startsAt, endsAt, generatorURL, fingerprint, values, valueString}], truncatedAlerts...}.
 *
 * The notification is translated into the documented generic schema and read by the same reader as the
 * generic source, so validation and limits are shared, and the generic evidence extractor reads the
 * "ip_profile" / "ip_top_urls" rows built here. The data comes from the alert rule labels (client_ip,
 * user_agent, uri, status, priority...) and from the evaluated query values.
 *
 * One notification group (the policy's "group by") is one alert of the module. Its id is a hash of the
 * group key plus the earliest "startsAt" of the group: the "firing" and the "resolved" notifications of
 * the same incident share it, and a later incident of the same group gets a new one.
 */
class Source implements InboundSourceInterface
{
    public const CODE = 'grafana';

    private const LABEL = 'Grafana';
    private const MAX_ALERTS = 100;
    private const GROUP_HASH_LENGTH = 16;
    /** Grafana renders an unset "endsAt" as 0001-01-01T00:00:00Z: anything before 2000 is ignored. */
    private const MIN_TIMESTAMP = 946684800;
    private const TITLE_STATUS_PREFIX = '/^\[(FIRING|RESOLVED)(:\d+)?\]\s*/i';
    private const RULE_UID_PATTERN = '#/alerting/grafana/([A-Za-z0-9_-]{1,64})/view#';
    private const VALUE_STRING_PATTERN = "/var='[^']*'[^\]]*?value=(-?[0-9.]+(?:[eE][-+]?[0-9]+)?)/";

    private const IP_LABELS = ['client_ip', 'ip', 'src_ip', 'source_ip', 'remote_addr', 'client_address', 'clientip'];
    private const USER_AGENT_LABELS = ['user_agent', 'http_user_agent', 'ua', 'useragent'];
    private const JA3_LABELS = ['ja3', 'ja3_fingerprint'];
    private const JA4_LABELS = ['ja4', 'ja4_fingerprint'];
    private const URL_LABELS = ['uri', 'url', 'path', 'request_uri'];
    private const STATUS_LABELS = ['status', 'status_code'];
    private const PRIORITY_LABELS = ['priority', 'severity'];
    private const FOLDER_LABEL = 'grafana_folder';
    private const WINDOW_LABEL = 'window';
    private const PRIORITY_MAP = [
        'critical' => 'CRITICAL',
        'high' => 'HIGH',
        'error' => 'HIGH',
        'warning' => 'MEDIUM',
        'medium' => 'MEDIUM',
        'info' => 'LOW',
        'low' => 'LOW',
    ];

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
        $alerts = $this->readAlerts($payload);
        $commonLabels = $this->stringMap($payload['commonLabels'] ?? null);
        $commonAnnotations = $this->stringMap($payload['commonAnnotations'] ?? null);
        $startsAt = $this->timestamps($alerts, 'startsAt');
        $openedAt = $startsAt === [] ? null : min($startsAt);
        $state = $this->resolveState($payload, $alerts);
        $endsAt = $state === NormalizedAlertInterface::STATE_CLOSED ? $this->timestamps($alerts, 'endsAt') : [];
        $condition = $commonLabels['alertname']
            ?? $this->stringMap($payload['groupLabels'] ?? null)['alertname']
            ?? $alerts[0]['labels']['alertname']
            ?? null;

        $normalized = $this->getReader()->normalize([
            'issue_id' => $this->buildIssueId($payload, $commonLabels, $openedAt),
            'state' => $state,
            'priority' => $this->resolvePriority($commonLabels, $alerts),
            'title' => $commonAnnotations['summary'] ?? $this->cleanTitle($payload['title'] ?? null) ?? $condition,
            'condition' => $condition,
            'condition_id' => $this->resolveRuleUid($alerts),
            'issue_url' => $alerts[0]['generatorURL'] ?? null,
            'opened_at' => $openedAt,
            'updated_at' => $endsAt === [] ? null : max($endsAt),
            'client_ip' => $this->labelValues($alerts, self::IP_LABELS),
            'user_agent' => $this->labelValues($alerts, self::USER_AGENT_LABELS),
            'ja3_fingerprint' => $this->labelValues($alerts, self::JA3_LABELS),
            'ja4_fingerprint' => $this->labelValues($alerts, self::JA4_LABELS),
            'ip_profile' => $this->buildIpProfile($alerts),
            'ip_top_urls' => $this->buildIpTopUrls($alerts),
            'policy' => $commonLabels[self::FOLDER_LABEL]
                ?? $this->labelValues($alerts, [self::FOLDER_LABEL])[0]
                ?? null,
            'trigger' => $commonAnnotations['description'] ?? $alerts[0]['annotations']['description'] ?? null,
        ]);
        return $this->withTruncationNote($normalized, $payload);
    }

    /**
     * Returns the generic schema reader for this source, creating it once.
     *
     * @return SchemaReader The generic schema reader, registered under this source's code.
     */
    private function getReader(): SchemaReader
    {
        return $this->reader ??= $this->readerFactory->create(['code' => self::CODE, 'label' => self::LABEL]);
    }

    /**
     * Reads the alerts of a Grafana notification.
     *
     * @param array $payload
     * @return array[] At most MAX_ALERTS alerts, with "labels" and "annotations" reduced to string maps.
     * @throws InvalidPayloadException
     */
    private function readAlerts(array $payload): array
    {
        $alerts = [];
        foreach (array_slice($this->list($payload['alerts'] ?? null), 0, self::MAX_ALERTS) as $alert) {
            if (is_array($alert)) {
                $alert['labels'] = $this->stringMap($alert['labels'] ?? null);
                $alert['annotations'] = $this->stringMap($alert['annotations'] ?? null);
                $alerts[] = $alert;
            }
        }
        if ($alerts === []) {
            throw new InvalidPayloadException(
                __('The payload is not a Grafana Alerting notification (it has no "alerts").')
            );
        }
        return $alerts;
    }

    /**
     * Builds the external id of the alert group.
     *
     * @param array $payload
     * @param string[] $commonLabels Label name => value.
     * @param int|null $openedAt
     * @return string "grafana:<group hash>[:<earliest startsAt>]", within the external id pattern.
     * @throws InvalidPayloadException
     */
    private function buildIssueId(array $payload, array $commonLabels, ?int $openedAt): string
    {
        $groupKey = is_string($payload['groupKey'] ?? null) ? trim($payload['groupKey']) : '';
        if ($groupKey === '') {
            // Without a group key, the labels the group was built from identify it.
            $labels = $this->stringMap($payload['groupLabels'] ?? null) ?: $commonLabels;
            if ($labels === []) {
                throw new InvalidPayloadException(
                    __('The Grafana notification has no "groupKey" nor group labels to identify it.')
                );
            }
            ksort($labels);
            $groupKey = (string)json_encode($labels);
        }
        $issueId = self::CODE . ':' . substr(hash('sha256', $groupKey), 0, self::GROUP_HASH_LENGTH);
        return $openedAt === null ? $issueId : $issueId . ':' . $openedAt;
    }

    /**
     * Resolves the alert state from the notification or alert statuses.
     *
     * @param array $payload
     * @param array[] $alerts
     * @return string|null Null lets the reader reject the payload as having no recognizable state.
     */
    private function resolveState(array $payload, array $alerts): ?string
    {
        $status = is_string($payload['status'] ?? null) ? strtolower(trim($payload['status'])) : '';
        if ($status === '') {
            $statuses = array_unique(array_map(
                static fn(array $alert): string => is_string($alert['status'] ?? null)
                    ? strtolower(trim($alert['status']))
                    : '',
                $alerts
            ));
            if (in_array('firing', $statuses, true)) {
                $status = 'firing';
            } elseif ($statuses === ['resolved']) {
                $status = 'resolved';
            }
        }
        return match ($status) {
            'firing' => NormalizedAlertInterface::STATE_OPEN,
            'resolved' => NormalizedAlertInterface::STATE_CLOSED,
            default => null,
        };
    }

    /**
     * Resolves the priority from the common labels or the alerts labels.
     *
     * @param string[] $commonLabels Label name => value.
     * @param array[] $alerts
     * @return string|null Mapped to CRITICAL / HIGH / MEDIUM / LOW; other values are left to the reader.
     */
    private function resolvePriority(array $commonLabels, array $alerts): ?string
    {
        $value = null;
        foreach (self::PRIORITY_LABELS as $label) {
            $value ??= ($commonLabels[$label] ?? '') !== '' ? $commonLabels[$label] : null;
        }
        $value ??= $this->labelValues($alerts, self::PRIORITY_LABELS)[0] ?? null;
        if ($value === null) {
            return null;
        }
        return self::PRIORITY_MAP[strtolower($value)] ?? strtoupper($value);
    }

    /**
     * Removes the status prefix from the notification title.
     *
     * @param mixed $title
     * @return string|null The notification title without its "[FIRING:2] " prefix, which changes over time.
     */
    private function cleanTitle(mixed $title): ?string
    {
        if (!is_string($title)) {
            return null;
        }
        $clean = trim((string)preg_replace(self::TITLE_STATUS_PREFIX, '', $title));
        return $clean === '' ? null : $clean;
    }

    /**
     * Returns the UID of the alert rule from the alerts rule links.
     *
     * @param array[] $alerts
     * @return string|null UID of the alert rule, read from the first rule link that has it.
     */
    private function resolveRuleUid(array $alerts): ?string
    {
        foreach ($alerts as $alert) {
            if (is_string($alert['generatorURL'] ?? null)
                && preg_match(self::RULE_UID_PATTERN, $alert['generatorURL'], $matches)
            ) {
                return $matches[1];
            }
        }
        return null;
    }

    /**
     * Returns the valid timestamps of a date field of the alerts.
     *
     * @param array[] $alerts
     * @param string $field "startsAt" or "endsAt".
     * @return int[] Valid epoch seconds.
     */
    private function timestamps(array $alerts, string $field): array
    {
        $result = [];
        foreach ($alerts as $alert) {
            if (!is_string($alert[$field] ?? null)) {
                continue;
            }
            // RFC 3339 with up to nanoseconds: the fraction is irrelevant and not always parseable.
            $seconds = strtotime((string)preg_replace('/\.\d+/', '', $alert[$field], 1));
            if ($seconds !== false && $seconds >= self::MIN_TIMESTAMP) {
                $result[] = $seconds;
            }
        }
        return $result;
    }

    /**
     * Returns the distinct values of the given labels across the alerts.
     *
     * @param array[] $alerts
     * @param string[] $labels Accepted label names, by preference.
     * @return string[] Distinct values, taking from each alert the first of those labels it has.
     */
    private function labelValues(array $alerts, array $labels): array
    {
        $values = [];
        foreach ($alerts as $alert) {
            $value = $this->label($alert, $labels);
            if ($value !== null) {
                $values[$value] = $value;
            }
        }
        return array_values($values);
    }

    /**
     * Returns the first non-empty value of the given labels of an alert.
     *
     * @param array $alert
     * @param string[] $labels
     * @return string|null
     */
    private function label(array $alert, array $labels): ?string
    {
        foreach ($labels as $label) {
            if (($alert['labels'][$label] ?? '') !== '') {
                return $alert['labels'][$label];
            }
        }
        return null;
    }

    /**
     * Returns the normalized client IP of an alert.
     *
     * @param array $alert
     * @return string|null Canonical client IP of the alert.
     */
    private function alertIp(array $alert): ?string
    {
        $ip = $this->label($alert, self::IP_LABELS);
        return $ip === null ? null : $this->cidrMatcher->normalizeIp($ip);
    }

    /**
     * Per-IP rows {client_ip, reqs, ua, window}. The alerts of one IP (one per series, e.g. per URL) are added up.
     *
     * @param array[] $alerts
     * @return array[]
     */
    private function buildIpProfile(array $alerts): array
    {
        $rows = [];
        foreach ($alerts as $alert) {
            $ip = $this->alertIp($alert);
            if ($ip === null) {
                continue;
            }
            $row = $rows[$ip] ?? ['client_ip' => $ip];
            $requests = $this->resolveRequests($alert);
            if ($requests !== null) {
                $row['reqs'] = ($row['reqs'] ?? 0) + $requests;
            }
            // Only set when known: an empty "ua" would read as "this IP sent no user agent".
            $userAgent = $this->label($alert, self::USER_AGENT_LABELS);
            if ($userAgent !== null) {
                $row['ua'] ??= $userAgent;
            }
            $window = $this->label($alert, [self::WINDOW_LABEL]);
            if ($window !== null) {
                $row['window'] ??= $window;
            }
            $rows[$ip] = $row;
        }
        return array_values($rows);
    }

    /**
     * Rows {client_ip, url, status, count} for the alerts whose series carry the requested URL.
     *
     * @param array[] $alerts
     * @return array[]
     */
    private function buildIpTopUrls(array $alerts): array
    {
        $rows = [];
        foreach ($alerts as $alert) {
            $ip = $this->alertIp($alert);
            $url = $this->label($alert, self::URL_LABELS);
            if ($ip === null || $url === null) {
                continue;
            }
            $status = $this->label($alert, self::STATUS_LABELS);
            $rows[] = [
                'client_ip' => $ip,
                'url' => $url,
                'status' => $status !== null && ctype_digit($status) ? (int)$status : null,
                'count' => $this->resolveRequests($alert) ?? 1,
            ];
        }
        return $rows;
    }

    /**
     * The evaluated query value of the alert ("values", or "valueString" when there are none). The
     * condition expression (threshold or math over the query) evaluates to 0 / 1, so those values only
     * count when there is nothing else; otherwise the largest value is the query result. A resolved alert
     * carries the values of the evaluation that no longer met the condition: not a count to keep.
     *
     * @param array $alert
     * @return int|null Null when unknown or zero.
     */
    private function resolveRequests(array $alert): ?int
    {
        if (is_string($alert['status'] ?? null) && strtolower($alert['status']) === 'resolved') {
            return null;
        }
        $values = [];
        foreach ($this->list($alert['values'] ?? null) as $value) {
            if (is_int($value) || is_float($value) || (is_string($value) && is_numeric($value))) {
                $values[] = (float)$value;
            }
        }
        if ($values === [] && is_string($alert['valueString'] ?? null)
            && preg_match_all(self::VALUE_STRING_PATTERN, $alert['valueString'], $matches)
        ) {
            $values = array_map('floatval', $matches[1]);
        }
        $values = array_filter($values, static fn(float $value): bool => is_finite($value) && $value > 0);
        if ($values === []) {
            return null;
        }
        $results = array_filter($values, static fn(float $value): bool => $value !== 1.0);
        $requests = (int)round(max($results ?: $values));
        return $requests > 0 ? $requests : null;
    }

    /**
     * Returns the value if it is an array, otherwise an empty array.
     *
     * @param mixed $value
     * @return array The value when it is an array, otherwise empty.
     */
    private function list(mixed $value): array
    {
        return is_array($value) ? $value : [];
    }

    /**
     * Reduces a value to a map of trimmed scalar strings.
     *
     * @param mixed $map
     * @return array<string, string> Only the scalar entries, as trimmed strings.
     */
    private function stringMap(mixed $map): array
    {
        $result = [];
        foreach ($this->list($map) as $key => $value) {
            if (is_string($key) && is_scalar($value) && !is_bool($value)) {
                $result[$key] = trim((string)$value);
            }
        }
        return $result;
    }

    /**
     * Grafana caps the alerts per notification ("Max alerts" of the contact point) and reports how many it
     * left out in "truncatedAlerts"; this reader also stops at MAX_ALERTS. The total is kept in the context
     * so the analyst knows the list of IPs is partial.
     *
     * @param NormalizedAlertInterface $alert
     * @param array $payload
     * @return NormalizedAlertInterface
     */
    private function withTruncationNote(NormalizedAlertInterface $alert, array $payload): NormalizedAlertInterface
    {
        $reported = $payload['truncatedAlerts'] ?? 0;
        $truncated = (is_numeric($reported) ? max(0, (int)$reported) : 0)
            + max(0, count($this->list($payload['alerts'] ?? null)) - self::MAX_ALERTS);
        if ($truncated === 0) {
            return $alert;
        }
        return new NormalizedAlert(
            sourceCode: $alert->getSourceCode(),
            externalId: $alert->getExternalId(),
            state: $alert->getState(),
            title: $alert->getTitle(),
            conditionName: $alert->getConditionName(),
            conditionRef: $alert->getConditionRef(),
            sourcePriority: $alert->getSourcePriority(),
            sourceUrl: $alert->getSourceUrl(),
            openedAt: $alert->getOpenedAt(),
            subjects: $alert->getSubjects(),
            context: $alert->getContext() + ['truncated_alerts' => $truncated],
            closedAt: $alert->getClosedAt()
        );
    }
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Analysis;

use MageLion\AiSentinel\Api\Data\SubjectInterface;
use Magento\Framework\Serialize\Serializer\Json;
use Magento\Framework\Stdlib\DateTime\TimezoneInterface;
use Throwable;

/**
 * Turns a stored alert (its analysis JSON, its subjects) into plain display data for the admin detail
 * page and the emails. Returns unescaped strings: most of them come from the monitored traffic, so
 * every template must escape them.
 */
class AlertPresenter
{
    /**
     * @param RulePool $rulePool
     * @param Json $json
     * @param TimezoneInterface $timezone
     */
    public function __construct(
        private readonly RulePool $rulePool,
        private readonly Json $json,
        private readonly TimezoneInterface $timezone
    ) {
    }

    /**
     * Returns the label of a severity level, or "Not analysed" when there is none.
     *
     * @param int|string|null $level
     * @return string
     */
    public function getSeverityLabel(int|string|null $level): string
    {
        return $level === null || $level === '' ? (string)__('Not analysed') : Severity::getLabel((int)$level);
    }

    /**
     * Returns the CSS code of a severity level, or "none" when there is none.
     *
     * @param int|string|null $level
     * @return string Level code for CSS classes ("critical", ...).
     */
    public function getSeverityCode(int|string|null $level): string
    {
        return $level === null || $level === '' ? 'none' : Severity::getCode((int)$level);
    }

    /**
     * Describes how the base severity level of an alert was chosen.
     *
     * @param array $alert Alert row.
     * @return string How the base level was chosen, e.g. "Source priority CRITICAL: High".
     */
    public function getBaseDescription(array $alert): string
    {
        $base = $this->decodeAnalysis($alert)['base'] ?? null;
        if (!is_array($base) || !isset($base['level'])) {
            return '-';
        }
        $label = Severity::getLabel((int)$base['level']);
        $value = (string)($base['value'] ?? '');
        if (($base['reason'] ?? '') === BaseLevelResolver::REASON_CONDITION) {
            return (string)__('Condition contains "%1": %2', $value, $label);
        }
        return $value === ''
            ? (string)__('No source priority: %1', $label)
            : (string)__('Source priority %1: %2', $value, $label);
    }

    /**
     * Returns the rule findings of an alert analysis as display rows.
     *
     * @param array $alert Alert row.
     * @return array<int, array{rule: string, level: int, level_label: string, level_code: string, target: string,
     *     count: int, examples: string[]}>
     */
    public function getFindings(array $alert): array
    {
        $findings = $this->decodeAnalysis($alert)['findings'] ?? [];
        if (!is_array($findings)) {
            return [];
        }
        $result = [];
        foreach ($findings as $finding) {
            if (!is_array($finding) || !isset($finding['rule'], $finding['level'])) {
                continue;
            }
            $level = (int)$finding['level'];
            $result[] = [
                'rule' => $this->rulePool->getLabel((string)$finding['rule']),
                'level' => $level,
                'level_label' => Severity::getLabel($level),
                'level_code' => Severity::getCode($level),
                'target' => $this->describeTarget($finding),
                'count' => (int)($finding['count'] ?? 1),
                'examples' => array_map('strval', array_filter((array)($finding['examples'] ?? []), 'is_scalar')),
            ];
        }
        return $result;
    }

    /**
     * Adds the severity label and code to subject rows and sorts them by severity.
     *
     * @param array[] $subjects Subject rows.
     * @return array[] The same rows plus "severity_label" and "severity_code", most severe first.
     */
    public function decorateSubjects(array $subjects): array
    {
        foreach ($subjects as &$subject) {
            $subject['severity_label'] = $this->getSeverityLabel($subject['severity'] ?? null);
            $subject['severity_code'] = $this->getSeverityCode($subject['severity'] ?? null);
        }
        unset($subject);
        usort(
            $subjects,
            static fn(array $a, array $b): int => [
                (int)($b['severity'] ?? -1),
                (int)($a['type'] !== SubjectInterface::TYPE_IP),
            ] <=> [
                (int)($a['severity'] ?? -1),
                (int)($b['type'] !== SubjectInterface::TYPE_IP),
            ]
        );
        return $subjects;
    }

    /**
     * Formats a stored UTC date in the configured timezone.
     *
     * @param string|null $utcDate "Y-m-d H:i:s" UTC as stored.
     * @return string In the configured timezone.
     */
    public function formatDate(?string $utcDate): string
    {
        if ($utcDate === null || $utcDate === '') {
            return '-';
        }
        try {
            return $this->timezone->formatDateTime(
                $this->timezone->date(new \DateTime($utcDate, new \DateTimeZone('UTC'))),
                \IntlDateFormatter::MEDIUM,
                \IntlDateFormatter::MEDIUM
            );
        } catch (Throwable) {
            return $utcDate;
        }
    }

    /**
     * Returns what a finding applies to: its IP, its subject or the whole alert.
     *
     * @param array $finding
     * @return string
     */
    private function describeTarget(array $finding): string
    {
        if (!empty($finding['ip'])) {
            return (string)$finding['ip'];
        }
        if (!empty($finding['subject_value'])) {
            return (string)$finding['subject_value'];
        }
        return (string)__('Whole alert (not attributed to one IP)');
    }

    /**
     * Decodes the analysis JSON of an alert, or returns an empty array.
     *
     * @param array $alert
     * @return array
     */
    private function decodeAnalysis(array $alert): array
    {
        if (empty($alert['analysis'])) {
            return [];
        }
        try {
            $analysis = $this->json->unserialize((string)$alert['analysis']);
        } catch (Throwable) {
            return [];
        }
        return is_array($analysis) ? $analysis : [];
    }
}

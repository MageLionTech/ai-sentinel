<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Analysis;

use MageLion\AiSentinel\Api\Data\SubjectInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Audit\AuditLogger;
use MageLion\AiSentinel\Model\Storage\AlertStorage;
use Magento\Framework\Serialize\Serializer\Json;
use Throwable;

/**
 * Computes the severity of an alert and of each of its subjects from its stored data: base level
 * (priority / condition) raised by the findings of every rule. Deterministic and idempotent, so it
 * is simply re-run whenever the alert changes (and by the "analyze" CLI after a config change).
 *
 * Attribution: a finding for an IP raises that IP; a finding the source did not attribute to an IP
 * (global URL lists, a user agent subject) raises the alert, and also its IP when there is exactly
 * one, since then it can only be about that IP.
 *
 * Evidence the source reports for all the traffic (e.g. the URLs of every client in the window) may
 * belong to someone else entirely, so a finding attributed to no subject is capped at a configured
 * level: a .env probe by another client must not make this alert critical.
 */
class AlertAnalyzer
{
    public const ANALYSIS_VERSION = 1;

    /**
     * @param AlertStorage $alertStorage
     * @param EvidenceExtractorPool $extractorPool
     * @param RulePool $rulePool
     * @param BaseLevelResolver $baseLevelResolver
     * @param Config $config
     * @param AuditLogger $auditLogger
     * @param Json $json
     */
    public function __construct(
        private readonly AlertStorage $alertStorage,
        private readonly EvidenceExtractorPool $extractorPool,
        private readonly RulePool $rulePool,
        private readonly BaseLevelResolver $baseLevelResolver,
        private readonly Config $config,
        private readonly AuditLogger $auditLogger,
        private readonly Json $json
    ) {
    }

    /**
     * Recomputes the severity of an alert and its subjects with the current rules.
     *
     * @param int $alertId
     * @return array{previous: ?int, severity: int, findings: int}|null Null if the alert does not exist.
     */
    public function analyze(int $alertId): ?array
    {
        $alert = $this->alertStorage->load($alertId);
        if ($alert === null) {
            return null;
        }
        $subjects = $this->alertStorage->getSubjects($alertId);
        $base = $this->baseLevelResolver->resolve($alert['source_priority'], $alert['condition_name']);
        $findings = $this->runRules((string)$alert['source_code'], $alert['context'], $subjects);

        $severity = $base['level'];
        foreach ($findings as $finding) {
            $severity = max($severity, $finding->getLevel());
        }
        $subjectLevels = $this->resolveSubjectLevels($subjects, $base['level'], $findings);

        $now = gmdate('Y-m-d H:i:s');
        $this->alertStorage->update($alertId, [
            'severity' => $severity,
            'analysis' => $this->json->serialize([
                'version' => self::ANALYSIS_VERSION,
                'base' => $base,
                'findings' => array_map(static fn(Finding $finding): array => $finding->toArray(), $findings),
            ]),
            'analyzed_at' => $now,
        ]);
        $this->alertStorage->updateSubjectSeverities($subjectLevels);

        $previous = $alert['severity'] === null ? null : (int)$alert['severity'];
        if ($previous !== $severity) {
            $this->auditLogger->log(
                'alert.severity',
                sprintf(
                    'Severity %s → %s (%d finding(s)): %s',
                    $previous === null ? '-' : Severity::getCode($previous),
                    Severity::getCode($severity),
                    count($findings),
                    $alert['title'] ?? $alert['external_id']
                ),
                AuditLogger::ENTITY_ALERT,
                $alertId,
                ['base' => $base, 'rules' => array_values(array_unique(array_map(
                    static fn(Finding $finding): string => $finding->getRuleCode(),
                    $findings
                )))]
            );
        }
        return ['previous' => $previous, 'severity' => $severity, 'findings' => count($findings)];
    }

    /**
     * Extracts the evidence of the alert context and returns the rule findings, highest level first.
     *
     * @param string $sourceCode
     * @param string|null $contextJson
     * @param array[] $subjects
     * @return Finding[]
     */
    private function runRules(string $sourceCode, ?string $contextJson, array $subjects): array
    {
        $extractor = $this->extractorPool->get($sourceCode);
        $evidence = new Evidence();
        if ($extractor !== null && $contextJson !== null && $contextJson !== '') {
            try {
                $context = $this->json->unserialize($contextJson);
            } catch (Throwable) {
                $context = null;
            }
            if (is_array($context)) {
                $evidence = $extractor->extract($context);
            }
        }
        $subjectData = array_map(
            static fn(array $subject): array => [
                'type' => (string)$subject['type'],
                'value' => (string)$subject['value'],
            ],
            $subjects
        );

        $maxUnattributed = $this->config->getUnattributedMaxLevel();
        $findings = [];
        foreach ($this->rulePool->getAll() as $rule) {
            foreach ($rule->evaluate($evidence, $subjectData) as $finding) {
                $findings[] = $this->capUnattributed($finding, $maxUnattributed);
            }
        }
        usort($findings, static fn(Finding $a, Finding $b): int => $b->getLevel() <=> $a->getLevel());
        return $findings;
    }

    /**
     * Caps the level of a finding not attributed to any subject.
     *
     * @param Finding $finding
     * @param int $maxLevel
     * @return Finding
     */
    private function capUnattributed(Finding $finding, int $maxLevel): Finding
    {
        if ($finding->getIp() !== null || $finding->getSubjectType() !== null || $finding->getLevel() <= $maxLevel) {
            return $finding;
        }
        return new Finding(
            ruleCode: $finding->getRuleCode(),
            level: $maxLevel,
            count: $finding->getCount(),
            examples: $finding->getExamples()
        );
    }

    /**
     * Computes the level of each subject from the base level and the findings concerning it.
     *
     * @param array[] $subjects Subject rows.
     * @param int $baseLevel
     * @param Finding[] $findings
     * @return array<int, int> Subject id => level.
     */
    private function resolveSubjectLevels(array $subjects, int $baseLevel, array $findings): array
    {
        $ipSubjects = array_filter(
            $subjects,
            static fn(array $subject): bool => $subject['type'] === SubjectInterface::TYPE_IP
        );
        $onlyIp = count($ipSubjects) === 1 ? (string)reset($ipSubjects)['value'] : null;

        $levels = [];
        foreach ($subjects as $subject) {
            $level = $baseLevel;
            foreach ($findings as $finding) {
                if ($this->concerns($finding, $subject, $onlyIp)) {
                    $level = max($level, $finding->getLevel());
                }
            }
            $levels[(int)$subject['subject_id']] = $level;
        }
        return $levels;
    }

    /**
     * Checks whether a finding concerns the given subject.
     *
     * @param Finding $finding
     * @param array $subject
     * @param string|null $onlyIp The alert's IP when it has exactly one.
     * @return bool
     */
    private function concerns(Finding $finding, array $subject, ?string $onlyIp): bool
    {
        if ($subject['type'] === SubjectInterface::TYPE_IP) {
            return $finding->getIp() === $subject['value']
                || ($finding->getIp() === null && $subject['value'] === $onlyIp);
        }
        return $finding->getSubjectType() === $subject['type'] && $finding->getSubjectValue() === $subject['value'];
    }
}

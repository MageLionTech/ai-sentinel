<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation;

use MageLion\AiSentinel\Api\Data\SubjectInterface;
use MageLion\AiSentinel\Api\MitigationPlaybookInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Analysis\Evidence;
use MageLion\AiSentinel\Model\Analysis\EvidenceExtractorPool;
use MageLion\AiSentinel\Model\Analysis\Severity;
use MageLion\AiSentinel\Model\Storage\AiAnalysisStorage;
use Magento\Framework\Serialize\Serializer\Json;
use Throwable;

/**
 * Builds the mitigation guide of an alert: for each subject, which kind of mitigation fits and the
 * steps to apply it on the configured platform. Only explains; nothing is executed.
 *
 * The kind comes from the latest valid official AI analysis when there is one (the AI also sees the
 * platform and explains its choice), and from the rules otherwise. The values in the steps (IP,
 * CIDR, patterns) are always computed here from validated data, never taken from the AI.
 */
class MitigationAdvisor
{
    public const SOURCE_AI = 'ai';
    public const SOURCE_RULES = 'rules';

    /**
     * Rules whose findings are requested paths worth blocking.
     */
    private const PATH_RULES = ['secret_probe', 'webshell_probe', 'foreign_cms_probe'];

    private const SAFE_USER_AGENT = '#^[A-Za-z0-9 ._/()+;:,-]{1,200}$#';
    private const SAFE_PATH = '#^/[A-Za-z0-9._/-]{1,200}$#';
    private const MAX_PATHS = 5;

    /**
     * @param Config $config
     * @param PlaybookPool $playbookPool
     * @param AiAnalysisStorage $aiAnalysisStorage
     * @param EvidenceExtractorPool $extractorPool
     * @param Json $json
     */
    public function __construct(
        private readonly Config $config,
        private readonly PlaybookPool $playbookPool,
        private readonly AiAnalysisStorage $aiAnalysisStorage,
        private readonly EvidenceExtractorPool $extractorPool,
        private readonly Json $json
    ) {
    }

    /**
     * Returns the mitigation kind and platform steps for each subject of the alert.
     *
     * @param array $alert Alert row (analysed by the rules).
     * @param array[] $subjects Subject rows.
     * @return array{platform: string, items: array[]} Items: {subject, type, type_label, source, note,
     *     guide} with guide as returned by the playbook (null for monitor/none). Empty items when the
     *     guide is disabled.
     */
    public function advise(array $alert, array $subjects): array
    {
        $playbook = $this->getPlaybook($alert);
        if ($playbook === null) {
            return ['platform' => '', 'items' => []];
        }
        $aiVerdicts = $this->getAiVerdicts((int)$alert['alert_id']);
        $findings = $this->decode($alert['analysis'])['findings'] ?? [];
        $evidence = $this->getEvidence($alert);
        $onlyIp = $this->onlyIp($subjects);

        $items = [];
        foreach ($subjects as $subject) {
            $ai = $aiVerdicts[(int)$subject['subject_id']] ?? null;
            $type = $ai['mitigation'] ?? $this->ruleType($subject, $findings);
            $target = $this->buildTarget($type, $subject, $alert, $ai, $findings, $evidence, $onlyIp);
            $items[] = $this->buildItem($target, $ai, $playbook) + [
                'subject_type' => (string)$subject['type'],
                'subject_value' => (string)$subject['value'],
            ];
        }
        return ['platform' => $playbook->getLabel(), 'items' => $items];
    }

    /**
     * Builds the guide item of one subject from its target and AI verdict.
     *
     * @param Target $target
     * @param array|null $ai AI verdict of the subject, if the kind comes from it.
     * @param MitigationPlaybookInterface $playbook
     * @return array
     */
    private function buildItem(Target $target, ?array $ai, MitigationPlaybookInterface $playbook): array
    {
        return [
            'subject' => $target->getSubject(),
            'ip' => $target->getIp(),
            'cidr' => $target->getCidr(),
            'user_agent' => $target->getUserAgent(),
            'paths' => $target->getPaths(),
            'type' => $target->getType(),
            'type_label' => MitigationType::getLabel($target->getType()),
            'source' => $ai !== null ? self::SOURCE_AI : self::SOURCE_RULES,
            'note' => $ai['mitigation_note'] ?? null,
            'guide' => $this->guide($playbook, $target),
        ];
    }

    /**
     * Returns the playbook of the configured platform, if the guide applies.
     *
     * @param array $alert
     * @return MitigationPlaybookInterface|null Null when the guide is disabled or does not apply yet.
     */
    private function getPlaybook(array $alert): ?MitigationPlaybookInterface
    {
        if (!$this->config->isMitigationEnabled() || $alert['severity'] === null) {
            return null;
        }
        return $this->playbookPool->get($this->config->getMitigationPlatform());
    }

    /**
     * Renders the playbook steps for the target when its kind is actionable.
     *
     * @param MitigationPlaybookInterface $playbook
     * @param Target $target
     * @return array|null Null for kinds without steps (monitor, none).
     */
    private function guide(MitigationPlaybookInterface $playbook, Target $target): ?array
    {
        return in_array($target->getType(), MitigationType::ACTIONABLE, true) ? $playbook->render($target) : null;
    }

    /**
     * Without AI, be conservative: a block is only suggested for an IP with hard evidence attributed
     * to it (secret, webshell or other-platform probes) and rated high enough. A high priority from
     * the source alone (volume, 404 bursts) can be a customer or a crawler: monitor it. Fingerprints
     * and user agents are shared by many clients: never blocked without the AI's judgement.
     *
     * @param array $subject
     * @param array $findings Stored rule findings.
     * @return string
     */
    private function ruleType(array $subject, array $findings): string
    {
        $level = $subject['severity'] === null ? Severity::INFO : (int)$subject['severity'];
        if ($subject['type'] === SubjectInterface::TYPE_IP
            && $level >= $this->config->getMitigationBlockMinSeverity()
            && $this->hasHardEvidence((string)$subject['value'], $findings)
        ) {
            return MitigationType::BLOCK_IP;
        }
        return $level >= Severity::MEDIUM ? MitigationType::MONITOR : MitigationType::NONE;
    }

    /**
     * Tells whether a path rule found hard evidence attributed to the IP.
     *
     * @param string $ip
     * @param array $findings
     * @return bool
     */
    private function hasHardEvidence(string $ip, array $findings): bool
    {
        foreach ($findings as $finding) {
            if (in_array($finding['rule'] ?? '', self::PATH_RULES, true) && ($finding['ip'] ?? null) === $ip) {
                return true;
            }
        }
        return false;
    }

    /**
     * Builds the mitigation target of a subject from validated data only.
     *
     * @param string $type
     * @param array $subject
     * @param array $alert
     * @param array|null $ai
     * @param array $findings
     * @param Evidence $evidence
     * @param string|null $onlyIp
     * @return Target
     */
    private function buildTarget(
        string $type,
        array $subject,
        array $alert,
        ?array $ai,
        array $findings,
        Evidence $evidence,
        ?string $onlyIp
    ): Target {
        $isIp = $subject['type'] === SubjectInterface::TYPE_IP;
        $ip = $isIp ? (string)$subject['value'] : null;
        $userAgent = $this->userAgentFor($subject, $evidence);
        $paths = $this->pathsFor($ip ?? $onlyIp, $findings);
        return new Target(
            type: $type,
            subject: $subject['type'] . ' ' . $subject['value'],
            alertId: (int)$alert['alert_id'],
            cidr: $ip === null ? null : $this->cidr($ip, ($ai['scope'] ?? '') === 'ipv6_64'),
            ip: $ip === null ? null : explode('/', $this->cidr($ip, ($ai['scope'] ?? '') === 'ipv6_64'))[0],
            ipv6: $ip !== null && str_contains($ip, ':'),
            userAgent: $userAgent,
            userAgentPattern: $this->userAgentPattern($userAgent),
            paths: $paths,
            pathPattern: $this->pathPattern($paths),
            reviewDays: $this->config->getMitigationReviewDays()
        );
    }

    /**
     * Returns the CIDR to block for an IP: the single address or its IPv6 /64.
     *
     * @param string $ip Canonical IP.
     * @param bool $ipv6Network Block the whole /64 (only meaningful for IPv6).
     * @return string
     */
    private function cidr(string $ip, bool $ipv6Network): string
    {
        if (!str_contains($ip, ':')) {
            return $ip . '/32';
        }
        if (!$ipv6Network) {
            return $ip . '/128';
        }
        $packed = (string)inet_pton($ip);
        return inet_ntop(substr($packed, 0, 8) . str_repeat("\0", 8)) . '/64';
    }

    /**
     * Returns the user agent of the subject, from itself or from the evidence profiles.
     *
     * @param array $subject
     * @param Evidence $evidence
     * @return string|null "" means the client sent no user agent.
     */
    private function userAgentFor(array $subject, Evidence $evidence): ?string
    {
        if ($subject['type'] === SubjectInterface::TYPE_USER_AGENT) {
            return (string)$subject['value'];
        }
        foreach ($evidence->getProfiles() as $profile) {
            if ($profile['ip'] === $subject['value']) {
                return $profile['user_agent'];
            }
        }
        return null;
    }

    /**
     * Builds a regular expression matching exactly the user agent.
     *
     * @param string|null $userAgent
     * @return string|null Literal as a regular expression, only for safe values.
     */
    private function userAgentPattern(?string $userAgent): ?string
    {
        if ($userAgent === '') {
            return '^$';
        }
        return $userAgent !== null && preg_match(self::SAFE_USER_AGENT, $userAgent) ? preg_quote($userAgent) : null;
    }

    /**
     * Collects the paths flagged by the path rules for the IP.
     *
     * @param string|null $ip
     * @param array $findings Stored rule findings.
     * @return string[] Paths the rules flagged for this IP (or for the whole alert).
     */
    private function pathsFor(?string $ip, array $findings): array
    {
        $paths = [];
        foreach ($findings as $finding) {
            if ($this->isPathFindingFor($finding, $ip)) {
                foreach ((array)($finding['examples'] ?? []) as $example) {
                    $paths[] = strtok((string)$example, '?');
                }
            }
        }
        return array_slice(array_values(array_unique(array_filter($paths))), 0, self::MAX_PATHS);
    }

    /**
     * Tells whether a finding is a path finding applicable to the IP.
     *
     * @param array $finding
     * @param string|null $ip
     * @return bool A path finding for this IP, or not attributed to any IP.
     */
    private function isPathFindingFor(array $finding, ?string $ip): bool
    {
        $findingIp = $finding['ip'] ?? null;
        return in_array($finding['rule'] ?? '', self::PATH_RULES, true) && ($findingIp === null || $findingIp === $ip);
    }

    /**
     * Builds a regular expression matching any of the safe paths.
     *
     * @param string[] $paths
     * @return string|null Alternation of the safe paths, or null if none is safe.
     */
    private function pathPattern(array $paths): ?string
    {
        $safe = array_filter($paths, static fn(string $path): bool => preg_match(self::SAFE_PATH, $path) === 1);
        return $safe === [] ? null : '^(' . implode('|', array_map('preg_quote', $safe)) . ')$';
    }

    /**
     * Returns the IP of the alert when it is the only IP subject.
     *
     * @param array[] $subjects
     * @return string|null
     */
    private function onlyIp(array $subjects): ?string
    {
        $ips = array_filter(
            $subjects,
            static fn(array $subject): bool => $subject['type'] === SubjectInterface::TYPE_IP
        );
        return count($ips) === 1 ? (string)reset($ips)['value'] : null;
    }

    /**
     * Returns the mitigation verdicts of the latest valid AI analysis.
     *
     * @param int $alertId
     * @return array[] Latest valid official AI verdict by subject id (with a validated "mitigation").
     */
    private function getAiVerdicts(int $alertId): array
    {
        $result = $this->getLatestAiResult($alertId);
        $references = (array)($result['references'] ?? []);
        $verdicts = [];
        foreach ((array)($result['subjects'] ?? []) as $reference => $verdict) {
            $subjectId = (int)($references[$reference] ?? 0);
            if ($subjectId > 0 && $this->hasMitigation($verdict)) {
                $verdicts[$subjectId] = $verdict;
            }
        }
        return $verdicts;
    }

    /**
     * Returns the result of the latest valid official AI analysis of the alert.
     *
     * @param int $alertId
     * @return array Decoded result of the latest valid official AI analysis ([] if none or AI off).
     */
    private function getLatestAiResult(int $alertId): array
    {
        if (!$this->config->isAiEnabled()) {
            return [];
        }
        $analysis = $this->aiAnalysisStorage->getLatest($alertId, false, AiAnalysisStorage::STATUS_OK);
        return $analysis === null ? [] : $this->decode($analysis['result']);
    }

    /**
     * Tells whether a stored AI verdict carries a valid mitigation kind.
     *
     * @param mixed $verdict Stored (validated) verdict of one subject.
     * @return bool Whether it carries a mitigation kind (analyses made before prompt v2 do not).
     */
    private function hasMitigation(mixed $verdict): bool
    {
        return is_array($verdict) && in_array($verdict['mitigation'] ?? null, MitigationType::ALL, true);
    }

    /**
     * Extracts the evidence from the alert context with its source's extractor.
     *
     * @param array $alert
     * @return Evidence
     */
    private function getEvidence(array $alert): Evidence
    {
        $extractor = $this->extractorPool->get((string)$alert['source_code']);
        return $extractor === null ? new Evidence() : $extractor->extract($this->decode($alert['context']));
    }

    /**
     * Decodes a stored JSON value, returning an empty array on any failure.
     *
     * @param string|null $json
     * @return array
     */
    private function decode(?string $json): array
    {
        if ($json === null || $json === '') {
            return [];
        }
        try {
            $decoded = $this->json->unserialize($json);
        } catch (Throwable) {
            return [];
        }
        return is_array($decoded) ? $decoded : [];
    }
}

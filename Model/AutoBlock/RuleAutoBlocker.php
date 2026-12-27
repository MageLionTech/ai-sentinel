<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\AutoBlock;

use MageLion\AiSentinel\Api\Data\SubjectInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Analysis\Evidence;
use MageLion\AiSentinel\Model\Audit\AuditLogger;
use MageLion\AiSentinel\Model\Config\Source\AiVerdict;
use MageLion\AiSentinel\Model\Mitigation\BlockManager;
use MageLion\AiSentinel\Model\Mitigation\BlockRule;
use MageLion\AiSentinel\Model\Mitigation\MitigationType;
use MageLion\AiSentinel\Model\Storage\AlertStorage;
use MageLion\AiSentinel\Model\Storage\MitigationStorage;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Serialize\Serializer\Json;
use Throwable;

/**
 * Automatic blocking of rules in the backend's rules list (Fastly rules dictionary), after the IPs.
 * Skipped when the configured backend only blocks addresses (nginx, Cloudflare):
 *  - PATHS (enabled by default): the paths that the hard-evidence rules (secret files, webshells,
 *    other platforms) attributed to an IP that qualifies for automatic blocking (rules level, AI
 *    "malicious" with enough confidence, not a claimed search engine, verifiers). Only paths the rule
 *    pattern matches on the path itself (a match in the query string only, like "?page_id=", would
 *    block a real page of the store): they never exist in the store, so blocking them stops the same
 *    probe from any other address. Vital paths are refused by the safeguards. At most MAX_PATHS per alert.
 *  - USER AGENTS (disabled by default, riskier): only when the AI explicitly chose "block the user
 *    agent" for an IP that qualifies as above (verifiers included), rating it malicious or suspicious
 *    (an aggressive crawler is often only "suspicious") with enough confidence, and the alert is at
 *    the configured level. Only the bot name is blocked, and only when the user agent has one that is
 *    not a search engine, a browser or an HTTP library name: anything else is left to a human.
 * TLS fingerprints are never blocked automatically. Every rule shares the circuit breaker, dry run,
 * duration by repetition and mandatory email of the IP blocks. Decisions are stored in the alert.
 */
class RuleAutoBlocker
{
    private const MAX_PATHS = 5;

    /**
     * Rules whose findings are requested paths that never exist in the store.
     */
    private const PATH_RULES = ['secret_probe', 'webshell_probe', 'foreign_cms_probe'];

    /**
     * @param Config $config
     * @param AlertStorage $alertStorage
     * @param MitigationStorage $mitigationStorage
     * @param BlockManager $blockManager
     * @param AutoBlockPolicy $policy
     * @param AuditLogger $auditLogger
     * @param Json $json
     */
    public function __construct(
        private readonly Config $config,
        private readonly AlertStorage $alertStorage,
        private readonly MitigationStorage $mitigationStorage,
        private readonly BlockManager $blockManager,
        private readonly AutoBlockPolicy $policy,
        private readonly AuditLogger $auditLogger,
        private readonly Json $json
    ) {
    }

    /**
     * Blocks the path and user agent rules that qualify for automatic blocking in an alert.
     *
     * @param array $alert
     * @param array[] $subjects
     * @param array[] $verdicts AI verdicts by subject id.
     * @param Evidence $evidence
     * @return void
     */
    public function handle(array $alert, array $subjects, array $verdicts, Evidence $evidence): void
    {
        try {
            if ($this->blockManager->getRuleTarget() === null) {
                return;
            }
        } catch (LocalizedException) {
            return;
        }
        $candidates = array_merge(
            $this->config->isAutoBlockPathsEnabled()
                ? $this->pathCandidates($alert, $subjects, $verdicts, $evidence)
                : [],
            $this->config->isAutoBlockUserAgentsEnabled()
                ? $this->userAgentCandidates($alert, $subjects, $verdicts, $evidence)
                : []
        );
        if ($candidates === []) {
            return;
        }
        [$decisions, $newBlock] = $this->applyCandidates(
            $alert,
            $candidates,
            $this->decode($alert['autoblock_rules'])
        );
        $changes = ['autoblock_rules' => $this->json->serialize($decisions)];
        if ($newBlock) {
            // A real block must always be emailed, even if the alert was already notified.
            $changes['autoblock_email_pending'] = 1;
        }
        $this->alertStorage->update((int)$alert['alert_id'], $changes);
    }

    /**
     * Decides every candidate rule not blocked yet and audits each decision.
     *
     * @param array $alert
     * @param array[] $candidates Keyed by rule key.
     * @param array $decisions Previous decisions of the alert, keyed by rule key.
     * @return array{0: array, 1: bool} Updated decisions, and whether a real block was applied now.
     */
    private function applyCandidates(array $alert, array $candidates, array $decisions): array
    {
        $newBlock = false;
        foreach ($candidates as $key => $candidate) {
            if (in_array(
                $decisions[$key]['status'] ?? null,
                [AutoBlocker::STATUS_BLOCKED, AutoBlocker::STATUS_DRY_RUN],
                true
            )) {
                continue;
            }
            $decisions[$key] = $this->decide($alert, $candidate);
            $newBlock = $newBlock || $decisions[$key]['status'] === AutoBlocker::STATUS_BLOCKED;
            $this->audit($alert, $decisions[$key]);
        }
        return [$decisions, $newBlock];
    }

    /**
     * Collects the probed paths of the IPs that qualify for automatic blocking.
     *
     * @param array $alert
     * @param array[] $subjects
     * @param array[] $verdicts
     * @param Evidence $evidence
     * @return array[] Rule candidates keyed by rule key.
     */
    private function pathCandidates(array $alert, array $subjects, array $verdicts, Evidence $evidence): array
    {
        $findings = (array)($this->decode($alert['analysis'])['findings'] ?? []);
        $candidates = [];
        foreach ($subjects as $subject) {
            if (!$this->qualifiesAsIp($alert, $subject, $verdicts[(int)$subject['subject_id']] ?? null, $evidence)) {
                continue;
            }
            foreach ($this->pathsOf((string)$subject['value'], $findings) as $path) {
                $candidates[BlockRule::PATH . ':' . $path] = [
                    'kind' => BlockRule::PATH,
                    'value' => $path,
                    'why' => sprintf('probed by %s', $subject['value']),
                ];
            }
        }
        return array_slice($candidates, 0, self::MAX_PATHS, true);
    }

    /**
     * Collects the bot-name rules the AI chose to block for qualifying IPs.
     *
     * @param array $alert
     * @param array[] $subjects
     * @param array[] $verdicts
     * @param Evidence $evidence
     * @return array[]
     */
    private function userAgentCandidates(
        array $alert,
        array $subjects,
        array $verdicts,
        Evidence $evidence
    ): array {
        if ((int)$alert['severity'] < $this->config->getAutoBlockMinSeverity()) {
            return [];
        }
        $candidates = [];
        foreach ($subjects as $subject) {
            $verdict = $verdicts[(int)$subject['subject_id']] ?? null;
            if (!$this->qualifiesAsIp(
                $alert,
                $subject,
                $verdict,
                $evidence,
                [AiVerdict::MALICIOUS, AiVerdict::SUSPICIOUS]
            )) {
                continue;
            }
            $candidate = $this->userAgentCandidate($subject, $verdict, $evidence);
            if ($candidate !== null) {
                $candidates[$candidate['kind'] . ':' . $candidate['value']] = $candidate;
            }
        }
        return $candidates;
    }

    /**
     * Builds the bot-name rule candidate for one subject.
     *
     * @param array $subject IP subject that qualifies for automatic blocking.
     * @param array|null $verdict
     * @param Evidence $evidence
     * @return array|null The bot-name rule the AI chose for this subject, if it qualifies.
     */
    private function userAgentCandidate(array $subject, ?array $verdict, Evidence $evidence): ?array
    {
        if (($verdict['mitigation'] ?? null) !== MitigationType::BLOCK_USER_AGENT) {
            return null;
        }
        $userAgent = $this->policy->userAgentOf((string)$subject['value'], $evidence);
        if ($userAgent === null || $userAgent === '' || $this->policy->checkProtectedBot($userAgent) !== null) {
            return null;
        }
        // Only an identifiable bot name; an exact user agent, a browser or a library name is left to a
        // human.
        $token = BlockRule::suggestToken($userAgent);
        if ($token === null || $this->policy->checkLibraryToken($token) !== null) {
            return null;
        }
        return [
            'kind' => BlockRule::USER_AGENT_TOKEN,
            'value' => $token,
            'why' => sprintf(
                'AI chose to block the user agent of %s (%s %.2f)',
                $subject['value'],
                $verdict['verdict'],
                $verdict['confidence']
            ),
        ];
    }

    /**
     * Checks whether an IP subject meets the automatic-blocking conditions.
     *
     * @param array $alert
     * @param array $subject
     * @param array|null $verdict
     * @param Evidence $evidence
     * @param string[] $verdicts AI verdicts that qualify.
     * @return bool Whether the IP meets the automatic-blocking conditions (except the breaker).
     */
    private function qualifiesAsIp(
        array $alert,
        array $subject,
        ?array $verdict,
        Evidence $evidence,
        array $verdicts = [AiVerdict::MALICIOUS]
    ): bool {
        return $subject['type'] === SubjectInterface::TYPE_IP
            && $subject['severity'] !== null
            && (int)$subject['severity'] >= $this->config->getAutoBlockMinSeverity()
            && $this->policy->checkAiVerdict($verdict, $verdicts, $verdicts === [AiVerdict::MALICIOUS]) === null
            && $this->policy->checkProtectedBot(
                $this->policy->userAgentOf((string)$subject['value'], $evidence)
            ) === null
            && $this->policy->checkVerifiers($alert, $subject) === null;
    }

    /**
     * Returns the paths the hard-evidence rules attributed to an IP.
     *
     * @param string $ip
     * @param array $findings
     * @return string[] Paths the hard-evidence rules attributed to this IP, matched on the path itself.
     */
    private function pathsOf(string $ip, array $findings): array
    {
        $paths = [];
        foreach ($findings as $finding) {
            $rule = (string)($finding['rule'] ?? '');
            if (!in_array($rule, self::PATH_RULES, true) || ($finding['ip'] ?? null) !== $ip) {
                continue;
            }
            $patterns = $this->config->getRulePatterns($rule);
            foreach ((array)($finding['examples'] ?? []) as $example) {
                $path = $this->matchedPath((string)$example, $patterns);
                if ($path !== null) {
                    $paths[] = $path;
                }
            }
        }
        return array_values(array_unique($paths));
    }

    /**
     * Returns the path of a URL when a rule pattern matches it.
     *
     * @param string $url Requested URL, as received.
     * @param string[] $patterns Compiled regular expressions of the rule.
     * @return string|null The path alone, when the rule matches it without its query string.
     */
    private function matchedPath(string $url, array $patterns): ?string
    {
        $path = (string)strtok($url, '?');
        if ($path === '') {
            return null;
        }
        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $path) === 1) {
                return $path;
            }
        }
        return null;
    }

    /**
     * Blocks a candidate rule, or simulates it in dry-run mode, unless already blocked or tripped.
     *
     * @param array $alert
     * @param array $candidate
     * @return array{kind: string, key: string, status: string, reason: string, mitigation_id: int|null}
     */
    private function decide(array $alert, array $candidate): array
    {
        $key = $candidate['kind'] . ':' . $candidate['value'];
        $target = (string)$this->blockManager->getRuleTarget();
        if ($this->mitigationStorage->findActive($target, $key) !== null) {
            return $this->decision($key, AutoBlocker::STATUS_ALREADY_BLOCKED, (string)__('Already blocked.'));
        }
        $breaker = $this->policy->checkCircuitBreaker();
        if ($breaker !== null) {
            return $this->decision($key, AutoBlocker::STATUS_SKIPPED, $breaker);
        }
        $ttl = $this->policy->ttlFor($target, $key);
        $reason = sprintf('Automatic: %s, alert #%d', $candidate['why'], $alert['alert_id']);
        try {
            if (!$this->config->isAutoBlockLive()) {
                $record = $this->blockManager->simulateRule(
                    $candidate['kind'],
                    $candidate['value'],
                    $ttl,
                    (int)$alert['alert_id'],
                    $reason,
                    AutoBlocker::ACTOR
                );
                return $this->decision(
                    $key,
                    AutoBlocker::STATUS_DRY_RUN,
                    (string)__('Dry run: it would have been blocked for %1 hours.', $ttl),
                    (int)$record['mitigation_id']
                );
            }
            $block = $this->blockManager->blockRule(
                $candidate['kind'],
                $candidate['value'],
                $ttl,
                (int)$alert['alert_id'],
                $reason,
                AutoBlocker::ACTOR,
                false,
                MitigationStorage::ORIGIN_AUTO
            );
            return $this->decision(
                $key,
                AutoBlocker::STATUS_BLOCKED,
                (string)__(
                    'Blocked in %1 until %2 UTC.',
                    $this->blockManager->getBackend()->getLabel(),
                    $block['expires_at']
                ),
                (int)$block['mitigation_id']
            );
        } catch (LocalizedException $exception) {
            return $this->decision($key, AutoBlocker::STATUS_SKIPPED, $exception->getMessage());
        }
    }

    /**
     * Builds a decision array for a rule.
     *
     * @param string $key
     * @param string $status
     * @param string $reason
     * @param int|null $mitigationId
     * @return array
     */
    private function decision(string $key, string $status, string $reason, ?int $mitigationId = null): array
    {
        return [
            'key' => $key,
            'status' => $status,
            'reason' => mb_substr($reason, 0, 512),
            'mitigation_id' => $mitigationId,
        ];
    }

    /**
     * Writes a rule decision to the audit log.
     *
     * @param array $alert
     * @param array $decision
     * @return void
     */
    private function audit(array $alert, array $decision): void
    {
        $this->auditLogger->log(
            'autoblock.' . $decision['status'],
            sprintf('Automatic blocking of rule %s: %s', $decision['key'], $decision['reason']),
            AuditLogger::ENTITY_ALERT,
            (int)$alert['alert_id'],
            [
                'rule' => $decision['key'],
                'mitigation_id' => $decision['mitigation_id'],
                'live' => $this->config->isAutoBlockLive(),
            ],
            AutoBlocker::ACTOR
        );
    }

    /**
     * Decodes a stored JSON value, returning an empty array when it is missing or invalid.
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

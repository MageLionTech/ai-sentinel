<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\AutoBlock;

use MageLion\AiSentinel\Api\Data\NormalizedAlertInterface;
use MageLion\AiSentinel\Api\Data\SubjectInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Analysis\Evidence;
use MageLion\AiSentinel\Model\Analysis\EvidenceExtractorPool;
use MageLion\AiSentinel\Model\Analysis\Severity;
use MageLion\AiSentinel\Model\Audit\AuditLogger;
use MageLion\AiSentinel\Model\Mitigation\BlockManager;
use MageLion\AiSentinel\Model\Mitigation\BlockSafeguards;
use MageLion\AiSentinel\Model\Processing\Outcome;
use MageLion\AiSentinel\Model\Storage\AiAnalysisStorage;
use MageLion\AiSentinel\Model\Storage\AlertStorage;
use MageLion\AiSentinel\Model\Storage\MitigationStorage;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Serialize\Serializer\Json;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Automatic blocking in the configured block backend (Fastly, nginx, Cloudflare...) for critical attacks,
 * in real time (right after the alert is analysed): IPs here, and then paths and user agents through
 * RuleAutoBlocker. TLS fingerprints are never blocked automatically (shared by too many clients).
 *
 * An IP is blocked automatically only if ALL of these hold:
 *  - the alert is open (a closed alert, including one received already closed, never triggers actions);
 *  - the rules rate the address at the configured level or higher (critical by default);
 *  - the latest valid official AI analysis says "malicious" with at least the configured confidence
 *    (rules alone never block; no AI analysis means no automatic block);
 *  - it does not claim to be a search engine or link-preview bot;
 *  - every registered verifier agrees;
 *  - the circuit breaker (maximum automatic blocks per hour, IPs and rules together) has not tripped;
 *  - BlockManager's safeguards pass: not internal, not allowlisted (module and backend), no recent
 *    orders (never confirmed automatically), and the backend is ready.
 * Anything else leaves the address to a human, with the reason recorded in the subject and shown in
 * the alert and the email. In dry-run mode the decision is recorded but nothing reaches the backend.
 * Never throws.
 */
class AutoBlocker
{
    public const ACTOR = 'system:autoblock';

    public const STATUS_BLOCKED = 'blocked';
    public const STATUS_DRY_RUN = 'dry_run';
    public const STATUS_SKIPPED = 'skipped';
    public const STATUS_ALREADY_BLOCKED = 'already_blocked';

    /**
     * New open notifications only: a closure never triggers actions.
     */
    private const TRIGGERS = [Outcome::OPENED, Outcome::UPDATED];

    /**
     * @param Config $config
     * @param AlertStorage $alertStorage
     * @param AiAnalysisStorage $aiAnalysisStorage
     * @param MitigationStorage $mitigationStorage
     * @param BlockManager $blockManager
     * @param BlockSafeguards $safeguards
     * @param AutoBlockPolicy $policy
     * @param RuleAutoBlocker $ruleAutoBlocker
     * @param EvidenceExtractorPool $extractorPool
     * @param AuditLogger $auditLogger
     * @param Json $json
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly Config $config,
        private readonly AlertStorage $alertStorage,
        private readonly AiAnalysisStorage $aiAnalysisStorage,
        private readonly MitigationStorage $mitigationStorage,
        private readonly BlockManager $blockManager,
        private readonly BlockSafeguards $safeguards,
        private readonly AutoBlockPolicy $policy,
        private readonly RuleAutoBlocker $ruleAutoBlocker,
        private readonly EvidenceExtractorPool $extractorPool,
        private readonly AuditLogger $auditLogger,
        private readonly Json $json,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Decides and records the automatic block of every candidate IP of an open alert.
     *
     * @param int $alertId
     * @param string|null $trigger Outcome that requested the follow-up.
     * @return void
     */
    public function handle(int $alertId, ?string $trigger): void
    {
        if (!$this->config->isEnabled()
            || !$this->config->isAutoBlockEnabled()
            || !in_array($trigger, self::TRIGGERS, true)
        ) {
            return;
        }
        try {
            $alert = $this->alertStorage->load($alertId);
            if ($alert === null || $alert['state'] !== NormalizedAlertInterface::STATE_OPEN) {
                return;
            }
            $verdicts = $this->getAiVerdicts($alertId);
            $evidence = $this->getEvidence($alert);
            $subjects = $this->alertStorage->getSubjects($alertId);
            foreach ($subjects as $subject) {
                if ($this->isCandidate($subject)) {
                    $this->record(
                        $alert,
                        $subject,
                        $this->decide($alert, $subject, $verdicts[(int)$subject['subject_id']] ?? null, $evidence)
                    );
                }
            }
            $this->ruleAutoBlocker->handle($alert, $subjects, $verdicts, $evidence);
        } catch (Throwable $exception) {
            $this->logger->error(
                sprintf('Automatic blocking of alert %d failed: %s', $alertId, $exception->getMessage()),
                ['exception' => $exception]
            );
        }
    }

    /**
     * Checks whether a subject is an IP eligible for automatic blocking.
     *
     * @param array $subject
     * @return bool An IP rated at the configured level or higher, not decided yet.
     */
    private function isCandidate(array $subject): bool
    {
        return $subject['type'] === SubjectInterface::TYPE_IP
            && $subject['severity'] !== null
            && (int)$subject['severity'] >= $this->config->getAutoBlockMinSeverity()
            && !in_array($subject['autoblock_status'], [self::STATUS_BLOCKED, self::STATUS_DRY_RUN], true);
    }

    /**
     * Decides whether to block a subject IP and applies the decision.
     *
     * @param array $alert
     * @param array $subject
     * @param array|null $verdict Validated AI verdict of the subject.
     * @param Evidence $evidence
     * @return array{status: string, reason: string, mitigation_id: int|null}
     */
    private function decide(array $alert, array $subject, ?array $verdict, Evidence $evidence): array
    {
        try {
            // Always the single address: a wider scope suggested by the AI is left to a human (it would
            // also block every other host of the network, whose orders and allowlists cannot be checked).
            $cidr = $this->safeguards->normalize($this->cidr((string)$subject['value']))['cidr'];
            $target = $this->blockManager->getIpTarget();
        } catch (LocalizedException $exception) {
            return $this->decision(self::STATUS_SKIPPED, $exception->getMessage());
        }
        if ($this->mitigationStorage->findActive($target, $cidr) !== null) {
            return $this->decision(self::STATUS_ALREADY_BLOCKED, (string)__('The address is already blocked.'));
        }
        $refusal = $this->findRefusal($alert, $subject, $verdict, $evidence);
        return $refusal !== null
            ? $this->decision(self::STATUS_SKIPPED, $refusal)
            : $this->apply($alert, $target, $cidr, (array)$verdict);
    }

    /**
     * Runs the automatic blocking checks and returns the first refusal.
     *
     * @param array $alert
     * @param array $subject
     * @param array|null $verdict
     * @param Evidence $evidence
     * @return string|null The first reason not to block automatically, in order of the checks.
     */
    private function findRefusal(array $alert, array $subject, ?array $verdict, Evidence $evidence): ?string
    {
        return $this->policy->checkAiVerdict($verdict)
            ?? $this->policy->checkProtectedBot($this->policy->userAgentOf((string)$subject['value'], $evidence))
            ?? $this->policy->checkVerifiers($alert, $subject)
            ?? $this->policy->checkCircuitBreaker();
    }

    /**
     * Blocks the address, or simulates it in dry-run mode.
     *
     * @param array $alert
     * @param string $target Stored target of IP blocks in the configured backend.
     * @param string $cidr
     * @param array $verdict
     * @return array
     */
    private function apply(array $alert, string $target, string $cidr, array $verdict): array
    {
        $ttl = $this->policy->ttlFor($target, $cidr);
        $reason = sprintf(
            'Automatic: AI %s (%.2f), rules %s, alert #%d',
            $verdict['verdict'],
            $verdict['confidence'],
            Severity::getCode((int)$alert['severity']),
            $alert['alert_id']
        );
        try {
            if (!$this->config->isAutoBlockLive()) {
                $record = $this->blockManager->simulate($cidr, $ttl, (int)$alert['alert_id'], $reason, self::ACTOR);
                return $this->decision(
                    self::STATUS_DRY_RUN,
                    (string)__('Dry run: it would have been blocked for %1 hours.', $ttl),
                    (int)$record['mitigation_id']
                );
            }
            $block = $this->blockManager->block(
                $cidr,
                $ttl,
                (int)$alert['alert_id'],
                $reason,
                self::ACTOR,
                false,
                MitigationStorage::ORIGIN_AUTO
            );
            return $this->decision(
                self::STATUS_BLOCKED,
                (string)__(
                    'Blocked in %1 until %2 UTC.',
                    $this->blockManager->getBackend()->getLabel(),
                    $block['expires_at']
                ),
                (int)$block['mitigation_id']
            );
        } catch (LocalizedException $exception) {
            return $this->decision(self::STATUS_SKIPPED, $exception->getMessage());
        }
    }

    /**
     * Returns the single-host CIDR of an IP.
     *
     * @param string $ip
     * @return string
     */
    private function cidr(string $ip): string
    {
        return $ip . (str_contains($ip, ':') ? '/128' : '/32');
    }

    /**
     * Stores the decision on the subject and writes it to the audit log.
     *
     * @param array $alert
     * @param array $subject
     * @param array $decision
     * @return void
     */
    private function record(array $alert, array $subject, array $decision): void
    {
        $this->alertStorage->updateSubject((int)$subject['subject_id'], [
            'autoblock_status' => $decision['status'],
            'autoblock_reason' => mb_substr($decision['reason'], 0, 512),
            'autoblock_mitigation_id' => $decision['mitigation_id'],
            // A real block must always be emailed, even if the alert was already notified.
            'autoblock_notified' => $decision['status'] === self::STATUS_BLOCKED ? 0 : 1,
        ]);
        $this->auditLogger->log(
            'autoblock.' . $decision['status'],
            sprintf('Automatic blocking of %s: %s', $subject['value'], $decision['reason']),
            AuditLogger::ENTITY_ALERT,
            (int)$alert['alert_id'],
            [
                'subject' => $subject['value'],
                'mitigation_id' => $decision['mitigation_id'],
                'live' => $this->config->isAutoBlockLive(),
            ],
            self::ACTOR
        );
    }

    /**
     * Builds a decision array.
     *
     * @param string $status
     * @param string $reason
     * @param int|null $mitigationId
     * @return array{status: string, reason: string, mitigation_id: int|null}
     */
    private function decision(string $status, string $reason, ?int $mitigationId = null): array
    {
        return ['status' => $status, 'reason' => $reason, 'mitigation_id' => $mitigationId];
    }

    /**
     * Returns the latest valid official AI verdicts of an alert.
     *
     * @param int $alertId
     * @return array[] Latest valid official AI verdict by subject id.
     */
    private function getAiVerdicts(int $alertId): array
    {
        if (!$this->config->isAiEnabled()) {
            return [];
        }
        $analysis = $this->aiAnalysisStorage->getLatest($alertId, false, AiAnalysisStorage::STATUS_OK);
        $result = $analysis === null ? [] : $this->decode($analysis['result']);
        $references = (array)($result['references'] ?? []);
        $verdicts = [];
        foreach ((array)($result['subjects'] ?? []) as $reference => $verdict) {
            if (isset($references[$reference]) && is_array($verdict)) {
                $verdicts[(int)$references[$reference]] = $verdict;
            }
        }
        return $verdicts;
    }

    /**
     * Extracts the evidence from the alert context with the source's extractor.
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

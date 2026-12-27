<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Ai;

use MageLion\AiSentinel\Exception\LlmException;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Audit\AuditLogger;
use MageLion\AiSentinel\Model\Config\Source\AiVerdict;
use MageLion\AiSentinel\Model\Llm\LlmRequest;
use MageLion\AiSentinel\Model\Llm\LlmResponse;
use MageLion\AiSentinel\Model\Llm\ProviderPool;
use MageLion\AiSentinel\Model\Processing\Outcome;
use MageLion\AiSentinel\Model\Storage\AiAnalysisStorage;
use MageLion\AiSentinel\Model\Storage\AlertStorage;
use Magento\Framework\Serialize\Serializer\Json;
use Psr\Log\LoggerInterface;
use Throwable;

/**
 * Asks the configured LLM for a verdict on every subject of an alert and stores it.
 *
 * The verdict is recorded and shown (admin, emails) next to the rules' result. It never changes the
 * severity or the notification decision; the only consumer that acts on it is the automatic blocking
 * (when enabled), which requires a valid official "malicious" verdict. Every attempt is stored,
 * including skipped and failed ones, and nothing here ever throws.
 *
 * Several analyses per alert are kept, never overwritten: the "official" ones use the configured
 * model and only a valid official one sets the alert's verdict; "comparison" runs (another model,
 * from the CLI) are stored next to them so models can be contrasted on the same alert.
 */
class AiAnalyzer
{
    /**
     * Notifications that change what the AI would see; a plain closure does not.
     */
    private const TRIGGERS = [Outcome::OPENED, Outcome::UPDATED, Outcome::CLOSED_WITHOUT_OPEN];

    private const MAX_RAW_OUTPUT = 20000;

    /**
     * Answer size per subject (verdict, up to 5 reasons, mitigation note) and fixed part (summary...):
     * a fixed limit cuts the JSON of alerts with many subjects (an invalid answer).
     */
    private const TOKENS_PER_SUBJECT = 300;
    private const TOKENS_BASE = 600;
    private const MAX_ANSWER_TOKENS = 8000;

    /**
     * @param Config $config
     * @param AlertStorage $alertStorage
     * @param AiAnalysisStorage $analysisStorage
     * @param PromptBuilder $promptBuilder
     * @param VerdictValidator $validator
     * @param ProviderPool $providerPool
     * @param AuditLogger $auditLogger
     * @param Json $json
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly Config $config,
        private readonly AlertStorage $alertStorage,
        private readonly AiAnalysisStorage $analysisStorage,
        private readonly PromptBuilder $promptBuilder,
        private readonly VerdictValidator $validator,
        private readonly ProviderPool $providerPool,
        private readonly AuditLogger $auditLogger,
        private readonly Json $json,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Called by the alert follow-up after the rules and before the notification.
     *
     * Runs at that point so the email can include the verdict.
     *
     * @param int $alertId
     * @param string|null $trigger
     * @return void
     */
    public function analyzeForTrigger(int $alertId, ?string $trigger): void
    {
        if (in_array($trigger, self::TRIGGERS, true)) {
            $this->analyze($alertId);
        }
    }

    /**
     * Runs the AI analysis of an alert, logging any failure instead of throwing it.
     *
     * @param int $alertId
     * @param bool $force Ignore the minimum severity and re-analyse identical input.
     * @param string|null $model Model to use instead of the configured one: a comparison run, which
     *     is stored but never becomes the alert's verdict.
     * @param bool $ignoreBudget Explicit runs from the CLI only.
     * @return array|null The stored attempt, or null if nothing was attempted (AI disabled, below the
     *     minimum severity, or same input as the last successful analysis).
     */
    public function analyze(
        int $alertId,
        bool $force = false,
        ?string $model = null,
        bool $ignoreBudget = false
    ): ?array {
        try {
            return $this->doAnalyze($alertId, $force, $model, $ignoreBudget);
        } catch (Throwable $exception) {
            $this->logger->error(sprintf('AI analysis of alert %d failed: %s', $alertId, $exception->getMessage()), [
                'exception' => $exception,
            ]);
            return null;
        }
    }

    /**
     * Builds the prompt without calling anything (for the CLI "--show-prompt").
     *
     * @param int $alertId
     * @return array|null {system, user, references}
     */
    public function preview(int $alertId): ?array
    {
        $alert = $this->alertStorage->load($alertId);
        if ($alert === null) {
            return null;
        }
        return $this->promptBuilder->build($alert, $this->alertStorage->getSubjects($alertId), $this->findings($alert));
    }

    /**
     * Builds the prompt and calls the model unless the input is unchanged or the budget is spent.
     *
     * @param int $alertId
     * @param bool $force
     * @param string|null $model
     * @param bool $ignoreBudget
     * @return array|null
     */
    private function doAnalyze(int $alertId, bool $force, ?string $model, bool $ignoreBudget): ?array
    {
        $alert = $this->alertStorage->load($alertId);
        if ($alert === null || !$this->isAnalysable($alert, $force)) {
            return null;
        }
        $model = $model !== null && trim($model) !== '' ? trim($model) : $this->config->getAiModel();
        $isComparison = $model !== $this->config->getAiModel();
        $subjects = $this->alertStorage->getSubjects($alertId);
        $prompt = $this->promptBuilder->build($alert, $subjects, $this->findings($alert));
        $inputHash = hash('sha256', implode("\n", [
            PromptBuilder::PROMPT_VERSION,
            $this->config->getAiProvider(),
            $model,
            $prompt['system'],
            $prompt['user'],
        ]));
        if (!$force && $this->isUnchanged($alertId, $inputHash)) {
            return null;
        }

        $base = [
            'alert_id' => $alertId,
            'provider' => $this->config->getAiProvider(),
            'model' => $model,
            'is_comparison' => (int)$isComparison,
            'prompt_version' => PromptBuilder::PROMPT_VERSION,
            'input_hash' => $inputHash,
        ];
        $budgetProblem = $ignoreBudget ? null : $this->checkBudget();
        if ($budgetProblem !== null) {
            return $this->store($base + [
                'status' => AiAnalysisStorage::STATUS_SKIPPED_BUDGET,
                'error_message' => $budgetProblem,
            ]);
        }
        return $this->call($alert, $subjects, $prompt, $base);
    }

    /**
     * Checks whether AI is enabled and the alert severity qualifies for analysis.
     *
     * @param array $alert
     * @param bool $force
     * @return bool
     */
    private function isAnalysable(array $alert, bool $force): bool
    {
        if (!$this->config->isEnabled() || !$this->config->isAiEnabled() || $alert['severity'] === null) {
            return false;
        }
        return $force || (int)$alert['severity'] >= $this->config->getAiMinSeverity();
    }

    /**
     * Checks whether the latest valid official analysis used the same input.
     *
     * @param int $alertId
     * @param string $inputHash
     * @return bool Whether the last official analysis was valid and had exactly this input.
     */
    private function isUnchanged(int $alertId, string $inputHash): bool
    {
        $latest = $this->analysisStorage->getLatest($alertId, false);
        return $latest !== null && $latest['input_hash'] === $inputHash
            && $latest['status'] === AiAnalysisStorage::STATUS_OK;
    }

    /**
     * Builds the LLM request for the prompt from the AI configuration.
     *
     * @param string $model
     * @param array $prompt
     * @return LlmRequest
     */
    private function buildRequest(string $model, array $prompt): LlmRequest
    {
        return new LlmRequest(
            model: $model,
            baseUrl: $this->config->getAiBaseUrl(),
            apiKey: $this->config->getAiApiKey(),
            timeout: $this->config->getAiTimeout(),
            maxTokens: $this->maxTokensFor(count($prompt['references'])),
            temperature: $this->config->getAiTemperature(),
            systemPrompt: $prompt['system'],
            userContent: $prompt['user'],
            schemaName: PromptBuilder::SCHEMA_NAME,
            schema: $this->promptBuilder->getSchema(),
            structuredOutput: $this->config->getAiStructuredOutput()
        );
    }

    /**
     * Computes the maximum answer tokens for the number of subjects.
     *
     * @param int $subjects Subjects sent.
     * @return int The configured limit, raised as needed for the number of subjects.
     */
    private function maxTokensFor(int $subjects): int
    {
        return max(
            $this->config->getAiMaxTokens(),
            min(self::MAX_ANSWER_TOKENS, self::TOKENS_BASE + self::TOKENS_PER_SUBJECT * $subjects)
        );
    }

    /**
     * Sends the prompt to the provider and stores the outcome.
     *
     * @param array $alert
     * @param array[] $subjects
     * @param array $prompt
     * @param array $base Row data shared by every outcome.
     * @return array
     */
    private function call(array $alert, array $subjects, array $prompt, array $base): array
    {
        $provider = $this->providerPool->get($base['provider']);
        if ($provider === null || $base['model'] === '') {
            return $this->store($base + [
                'status' => AiAnalysisStorage::STATUS_ERROR,
                'error_message' => 'The AI provider or the model is not configured.',
            ]);
        }
        $request = $this->buildRequest($base['model'], $prompt);

        $started = microtime(true);
        try {
            $response = $provider->complete($request);
        } catch (LlmException $exception) {
            return $this->store($base + [
                'status' => AiAnalysisStorage::STATUS_ERROR,
                'error_message' => $exception->getMessage(),
                'latency_ms' => (int)round((microtime(true) - $started) * 1000),
            ]);
        }
        $latency = (int)round((microtime(true) - $started) * 1000);
        return $this->recordAnswer($alert, $subjects, $prompt, $base, $response, $latency);
    }

    /**
     * Validates the answer, stores it and, if it is a valid official one, applies it to the alert.
     *
     * @param array $alert
     * @param array[] $subjects
     * @param array $prompt
     * @param array $base
     * @param LlmResponse $response
     * @param int $latency Milliseconds.
     * @return array
     */
    private function recordAnswer(
        array $alert,
        array $subjects,
        array $prompt,
        array $base,
        LlmResponse $response,
        int $latency
    ): array {
        $types = array_column($subjects, 'type', 'subject_id');
        $validated = $this->validator->validate($response->getOutput(), $prompt['references'], $types);
        [$verdict, $confidence] = $this->mostSerious($validated['subjects']);

        $row = $this->store($base + [
            'status' => $validated['valid'] ? AiAnalysisStorage::STATUS_OK : AiAnalysisStorage::STATUS_INVALID,
            'verdict' => $verdict,
            'confidence' => $confidence,
            'result' => $this->json->serialize([
                'summary' => $validated['summary'],
                'subjects' => $validated['subjects'],
                'references' => $prompt['references'],
            ]),
            'raw_output' => mb_substr($response->getRawOutput(), 0, self::MAX_RAW_OUTPUT),
            'error_message' => $validated['errors'] === [] ? null : implode("\n", $validated['errors']),
            'input_tokens' => $response->getInputTokens(),
            'output_tokens' => $response->getOutputTokens(),
            'latency_ms' => $latency,
        ]);
        // Only a valid official analysis becomes the alert's verdict: an invalid answer or another
        // model's opinion must not replace it.
        if ($validated['valid'] && !$base['is_comparison']) {
            $this->applyToAlert(
                (int)$alert['alert_id'],
                $validated['subjects'],
                $prompt['references'],
                $verdict,
                $confidence
            );
        }
        $this->auditLogger->log(
            'ai.analysis',
            sprintf(
                'AI verdict (%s%s): %s (%.2f) - rules severity %s: %s',
                $base['is_comparison'] ? 'comparison, ' : '',
                $base['model'],
                $verdict,
                $confidence,
                $alert['severity'],
                $alert['title'] ?? $alert['external_id']
            ),
            AuditLogger::ENTITY_ALERT,
            (int)$alert['alert_id'],
            ['analysis_id' => $row['analysis_id'], 'model' => $base['model'], 'status' => $row['status']]
        );
        return $row;
    }

    /**
     * Checks the hourly call and token limits.
     *
     * @return string|null Why the budget does not allow a call now, or null if it does.
     */
    private function checkBudget(): ?string
    {
        $usage = $this->analysisStorage->getUsageSince(3600);
        $maxCalls = $this->config->getAiMaxCallsPerHour();
        if ($maxCalls > 0 && $usage['calls'] >= $maxCalls) {
            return sprintf('Hourly limit of %d AI calls reached.', $maxCalls);
        }
        $maxTokens = $this->config->getAiMaxTokensPerHour();
        if ($maxTokens > 0 && $usage['tokens'] >= $maxTokens) {
            return sprintf('Hourly limit of %d AI tokens reached.', $maxTokens);
        }
        return null;
    }

    /**
     * Picks the most serious verdict among the subjects.
     *
     * @param array[] $subjects Validated verdicts by reference.
     * @return array{0: string, 1: float} Most serious verdict and its highest confidence.
     */
    private function mostSerious(array $subjects): array
    {
        foreach (AiVerdict::SERIOUSNESS as $verdict) {
            $confidences = [];
            foreach ($subjects as $subject) {
                if ($subject['verdict'] === $verdict) {
                    $confidences[] = $subject['confidence'];
                }
            }
            if ($confidences !== []) {
                return [$verdict, (float)max($confidences)];
            }
        }
        return [AiVerdict::UNKNOWN, 0.0];
    }

    /**
     * Writes the validated verdicts to the subjects and the alert.
     *
     * @param int $alertId
     * @param array[] $subjects Validated verdicts by reference.
     * @param int[] $references Reference => subject id.
     * @param string $verdict
     * @param float $confidence
     * @return void
     */
    private function applyToAlert(
        int $alertId,
        array $subjects,
        array $references,
        string $verdict,
        float $confidence
    ): void {
        foreach ($subjects as $reference => $subject) {
            $this->alertStorage->updateSubject($references[$reference], [
                'ai_verdict' => $subject['verdict'],
                'ai_confidence' => $subject['confidence'],
                'ai_recommended_action' => $subject['recommended_action'],
            ]);
        }
        $this->alertStorage->update($alertId, [
            'ai_verdict' => $verdict,
            'ai_confidence' => $confidence,
            'ai_analyzed_at' => gmdate('Y-m-d H:i:s'),
        ]);
    }

    /**
     * Stores an analysis attempt, logging it when it did not succeed.
     *
     * @param array $data
     * @return array The stored row.
     */
    private function store(array $data): array
    {
        $data['analysis_id'] = $this->analysisStorage->insert($data);
        if ($data['status'] !== AiAnalysisStorage::STATUS_OK) {
            $this->logger->warning(sprintf(
                'AI analysis of alert %d: %s. %s',
                $data['alert_id'],
                $data['status'],
                $data['error_message'] ?? ''
            ));
        }
        return $data;
    }

    /**
     * Returns the rule findings of the alert.
     *
     * @param array $alert
     * @return array Rule findings stored in the alert analysis.
     */
    private function findings(array $alert): array
    {
        try {
            $analysis = $alert['analysis'] ? $this->json->unserialize((string)$alert['analysis']) : [];
        } catch (Throwable) {
            return [];
        }
        return is_array($analysis['findings'] ?? null) ? $analysis['findings'] : [];
    }
}

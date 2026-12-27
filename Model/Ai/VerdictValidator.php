<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Ai;

use MageLion\AiSentinel\Api\Data\SubjectInterface;
use MageLion\AiSentinel\Model\Config\Source\AiVerdict;
use MageLion\AiSentinel\Model\Mitigation\MitigationType;

/**
 * Checks the AI answer against the schema in PHP, whatever the provider promised: the answer is
 * untrusted output. Anything malformed becomes "unknown", which never leads to an action. Also
 * enforces invariants the prompt asks for but cannot guarantee (e.g. "block" only for "malicious",
 * never an automatic block of a fingerprint or user agent).
 */
class VerdictValidator
{
    private const MAX_REASONS = 5;
    private const MAX_REASON_LENGTH = 300;
    private const MAX_SUMMARY_LENGTH = 1000;

    /**
     * Validates the decoded LLM answer, filling unanswered subjects with an unknown verdict.
     *
     * @param array|null $output Decoded answer.
     * @param int[] $references Reference => subject id, as sent.
     * @param string[] $subjectTypes Subject id => subject type.
     * @return array{valid: bool, summary: string, subjects: array<string, array>, errors: string[]}
     *     "subjects" has one entry per reference sent, always.
     */
    public function validate(?array $output, array $references, array $subjectTypes): array
    {
        $errors = [];
        $valid = is_array($output['subjects'] ?? null);
        if (!$valid) {
            $errors[] = 'The answer is not a JSON object with a "subjects" list.';
        }
        $answered = $valid ? $this->validateSubjects($output['subjects'], $references, $subjectTypes, $errors) : [];

        $subjects = [];
        foreach (array_keys($references) as $reference) {
            $subjects[$reference] = $answered[$reference] ?? $this->unknown('No answer for this subject.');
        }
        return [
            'valid' => $valid,
            'summary' => $this->summary($output),
            'subjects' => $subjects,
            'errors' => $errors,
        ];
    }

    /**
     * Validates the answered subjects, ignoring unknown and duplicated references.
     *
     * @param array $items Answered subjects.
     * @param int[] $references
     * @param string[] $subjectTypes
     * @param string[] $errors
     * @return array[] Validated verdicts by reference.
     */
    private function validateSubjects(array $items, array $references, array $subjectTypes, array &$errors): array
    {
        $answered = [];
        foreach ($items as $index => $item) {
            $reference = $this->reference($item);
            if ($reference === null || !isset($references[$reference])) {
                $errors[] = sprintf('Subject #%d has an unknown reference; ignored.', (int)$index);
                continue;
            }
            if (isset($answered[$reference])) {
                $errors[] = sprintf('Reference %s answered twice; the first answer is kept.', $reference);
                continue;
            }
            $type = $subjectTypes[$references[$reference]] ?? '';
            $answered[$reference] = $this->validateSubject($item, $type, $errors, $reference);
        }
        return $answered;
    }

    /**
     * Returns the trimmed and truncated summary of the answer, or an empty string.
     *
     * @param array|null $output
     * @return string
     */
    private function summary(?array $output): string
    {
        $summary = $output['summary'] ?? null;
        return is_string($summary) ? mb_substr(trim($summary), 0, self::MAX_SUMMARY_LENGTH) : '';
    }

    /**
     * Returns the verdict if it is one of the allowed values, null otherwise.
     *
     * @param mixed $value
     * @return string|null
     */
    private function verdict(mixed $value): ?string
    {
        return in_array($value, AiVerdict::SERIOUSNESS, true) ? $value : null;
    }

    /**
     * Returns the confidence as a float if it is a number between 0 and 1.
     *
     * @param mixed $value
     * @return float|null Null unless it is a number between 0 and 1.
     */
    private function confidence(mixed $value): ?float
    {
        return is_numeric($value) && (float)$value >= 0 && (float)$value <= 1 ? (float)$value : null;
    }

    /**
     * Returns the subject reference of an answered item, if it is a string.
     *
     * @param mixed $item
     * @return string|null
     */
    private function reference(mixed $item): ?string
    {
        return is_array($item) && is_string($item['ref'] ?? null) ? $item['ref'] : null;
    }

    /**
     * Validates the verdict of one subject, falling back to unknown when it is invalid.
     *
     * @param array $item
     * @param string $type Subject type.
     * @param string[] $errors
     * @param string $reference
     * @return array{verdict: string, confidence: float, recommended_action: string, scope: string, reasons: string[]}
     */
    private function validateSubject(array $item, string $type, array &$errors, string $reference): array
    {
        $item += [
            'verdict' => null,
            'confidence' => null,
            'recommended_action' => null,
            'scope' => null,
            'reasons' => [],
            'mitigation' => null,
            'mitigation_note' => null,
        ];
        $verdict = $this->verdict($item['verdict']);
        $confidence = $this->confidence($item['confidence']);
        if ($verdict === null || $confidence === null) {
            $errors[] = sprintf('Reference %s has an invalid verdict or confidence; treated as unknown.', $reference);
            return $this->unknown('Invalid verdict or confidence in the answer.');
        }
        return [
            'verdict' => $verdict,
            'confidence' => round($confidence, 3),
            'recommended_action' => $this->action($item['recommended_action'], $verdict, $type),
            'scope' => $this->scope($item['scope'], $type),
            'reasons' => $this->reasons($item['reasons']),
            'mitigation' => $this->mitigation($item['mitigation'], $verdict, $type),
            'mitigation_note' => $this->text($item['mitigation_note'], self::MAX_REASON_LENGTH),
        ];
    }

    /**
     * Validates the suggested mitigation type against the verdict and the subject type.
     *
     * @param mixed $mitigation
     * @param string $verdict
     * @param string $type Subject type.
     * @return string|null Null when missing or invalid (the rules then decide).
     */
    private function mitigation(mixed $mitigation, string $verdict, string $type): ?string
    {
        if (!in_array($mitigation, MitigationType::ALL, true)) {
            return null;
        }
        if ($verdict === AiVerdict::LEGITIMATE) {
            return MitigationType::NONE;
        }
        if ($mitigation === MitigationType::BLOCK_IP && $type !== SubjectInterface::TYPE_IP) {
            return MitigationType::MONITOR;
        }
        return $mitigation;
    }

    /**
     * Returns the trimmed and truncated text, or an empty string if it is not a string.
     *
     * @param mixed $value
     * @param int $maxLength
     * @return string
     */
    private function text(mixed $value, int $maxLength): string
    {
        return is_string($value) ? mb_substr(trim($value), 0, $maxLength) : '';
    }

    /**
     * Validates the recommended action against the verdict and the subject type.
     *
     * @param mixed $action
     * @param string $verdict
     * @param string $type
     * @return string "block" only for a malicious IP; anything else asked to be blocked becomes a suggestion.
     */
    private function action(mixed $action, string $verdict, string $type): string
    {
        if (!in_array($action, PromptBuilder::RECOMMENDED_ACTIONS, true)) {
            return 'notify';
        }
        if ($action === 'block' && ($verdict !== AiVerdict::MALICIOUS || $type !== SubjectInterface::TYPE_IP)) {
            return 'suggest_block';
        }
        return $action;
    }

    /**
     * Returns the block scope, "none" when invalid or the subject is not an IP.
     *
     * @param mixed $scope
     * @param string $type
     * @return string
     */
    private function scope(mixed $scope, string $type): string
    {
        if ($type !== SubjectInterface::TYPE_IP || !in_array($scope, PromptBuilder::SCOPES, true)) {
            return 'none';
        }
        return $scope;
    }

    /**
     * Returns the non-empty reasons, truncated and limited in number.
     *
     * @param mixed $reasons
     * @return string[]
     */
    private function reasons(mixed $reasons): array
    {
        $clean = [];
        foreach (is_array($reasons) ? $reasons : [] as $reason) {
            if (is_string($reason) && trim($reason) !== '') {
                $clean[] = mb_substr(trim($reason), 0, self::MAX_REASON_LENGTH);
            }
            if (count($clean) >= self::MAX_REASONS) {
                break;
            }
        }
        return $clean;
    }

    /**
     * Builds an unknown verdict with the given reason.
     *
     * @param string $reason
     * @return array
     */
    private function unknown(string $reason): array
    {
        return [
            'verdict' => AiVerdict::UNKNOWN,
            'confidence' => 0.0,
            'recommended_action' => 'notify',
            'scope' => 'none',
            'reasons' => [$reason],
        ];
    }
}

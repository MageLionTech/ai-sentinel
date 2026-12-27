<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Ai;

use MageLion\AiSentinel\Model\Config\Source\AiVerdict;
use Magento\Framework\Serialize\Serializer\Json;
use Throwable;

/**
 * Turns stored AI analysis attempts into display data for the admin and the emails. Returns
 * unescaped strings (the reasons are model output about attacker-controlled data): templates escape.
 */
class AiResultPresenter
{
    /**
     * @param Json $json
     */
    public function __construct(private readonly Json $json)
    {
    }

    /**
     * Adds the decoded summary, labels and per-subject verdicts to an analysis row.
     *
     * @param array $analysis Attempt row.
     * @param array[] $subjects Subject rows of the alert.
     * @return array The row plus "summary", "verdict_label", "kind_label" and "subjects" (one per
     *     subject answered: "subject_id", "subject", "verdict", "verdict_label", "confidence",
     *     "recommended_action", "scope", "reasons").
     */
    public function present(array $analysis, array $subjects): array
    {
        $result = $this->decode($analysis['result'] ?? null);
        return $analysis + [
            'summary' => (string)($result['summary'] ?? ''),
            'verdict_label' => AiVerdict::getLabel($analysis['verdict'] ?? null),
            'kind_label' => (string)(!empty($analysis['is_comparison']) ? __('Comparison') : __('Official')),
            'subjects' => $this->presentSubjects($result, $subjects),
        ];
    }

    /**
     * Pairs each answered subject verdict with its subject row.
     *
     * @param array $result Decoded result.
     * @param array[] $subjects Subject rows of the alert.
     * @return array[]
     */
    private function presentSubjects(array $result, array $subjects): array
    {
        $subjectsById = array_column($subjects, null, 'subject_id');
        $references = (array)($result['references'] ?? []);
        $described = [];
        foreach ((array)($result['subjects'] ?? []) as $reference => $verdict) {
            $verdict = (array)$verdict;
            $subjectId = (int)($references[$reference] ?? 0);
            $subject = $subjectsById[$subjectId] ?? ['type' => '', 'value' => (string)$reference];
            $described[] = $verdict + [
                'subject_id' => $subjectId,
                'subject' => trim($subject['type'] . ' ' . $subject['value']),
                'verdict_label' => AiVerdict::getLabel($verdict['verdict'] ?? null),
            ];
        }
        return $described;
    }

    /**
     * Translates a recommended action code into a label.
     *
     * @param string $action
     * @return string Translated recommended action.
     */
    public function getActionLabel(string $action): string
    {
        return (string)match ($action) {
            'none' => __('No action'),
            'notify' => __('Review manually'),
            'suggest_block' => __('Consider blocking'),
            'block' => __('Block it'),
            default => $action,
        };
    }

    /**
     * Groups the subject verdicts of several analyses into one row per subject.
     *
     * @param array[] $presented Presented analyses.
     * @return array[] One row per subject: "subject" and "cells" keyed by analysis_id (verdict data).
     */
    public function buildMatrix(array $presented): array
    {
        $rows = [];
        foreach ($presented as $analysis) {
            foreach ($analysis['subjects'] as $subject) {
                $key = $subject['subject_id'] ?: $subject['subject'];
                $rows[$key]['subject'] ??= $subject['subject'];
                $rows[$key]['cells'][(int)$analysis['analysis_id']] = $subject;
            }
        }
        return array_values($rows);
    }

    /**
     * Decodes a stored JSON result, returning an empty array when it is missing or invalid.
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

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Analysis;

/**
 * One rule match, aggregated per rule and subject (e.g. "IP x requested 176 secret files").
 */
class Finding
{
    /**
     * @param string $ruleCode
     * @param int $level One of the Severity constants.
     * @param string|null $ip IP the evidence belongs to; null when the source does not attribute it.
     * @param string|null $subjectType Non-IP subject the finding is about (e.g. a user agent), if any.
     * @param string|null $subjectValue
     * @param int $count Matching requests (or 1 when not countable).
     * @param string[] $examples A few matching values, as received (untrusted).
     */
    public function __construct(
        private readonly string $ruleCode,
        private readonly int $level,
        private readonly ?string $ip = null,
        private readonly ?string $subjectType = null,
        private readonly ?string $subjectValue = null,
        private readonly int $count = 1,
        private readonly array $examples = []
    ) {
    }

    /**
     * @return string
     */
    public function getRuleCode(): string
    {
        return $this->ruleCode;
    }

    /**
     * @return int
     */
    public function getLevel(): int
    {
        return $this->level;
    }

    /**
     * @return string|null
     */
    public function getIp(): ?string
    {
        return $this->ip;
    }

    /**
     * @return string|null
     */
    public function getSubjectType(): ?string
    {
        return $this->subjectType;
    }

    /**
     * @return string|null
     */
    public function getSubjectValue(): ?string
    {
        return $this->subjectValue;
    }

    /**
     * @return int
     */
    public function getCount(): int
    {
        return $this->count;
    }

    /**
     * @return string[]
     */
    public function getExamples(): array
    {
        return $this->examples;
    }

    /**
     * @return array JSON-serializable, as stored in the alert's analysis.
     */
    public function toArray(): array
    {
        return [
            'rule' => $this->ruleCode,
            'level' => $this->level,
            'ip' => $this->ip,
            'subject_type' => $this->subjectType,
            'subject_value' => $this->subjectValue,
            'count' => $this->count,
            'examples' => $this->examples,
        ];
    }
}

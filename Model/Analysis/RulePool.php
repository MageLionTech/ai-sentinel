<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Analysis;

use MageLion\AiSentinel\Api\RuleInterface;

/**
 * Analysis rules registered via di.xml ("rules" argument, item name = rule code). An extension
 * module adds its own rules there.
 */
class RulePool
{
    /**
     * @param RuleInterface[] $rules
     */
    public function __construct(private readonly array $rules = [])
    {
    }

    /**
     * Returns the registered analysis rules.
     *
     * @return RuleInterface[]
     */
    public function getAll(): array
    {
        return array_filter($this->rules, static fn($rule): bool => $rule instanceof RuleInterface);
    }

    /**
     * Returns the label of a rule by its code.
     *
     * @param string $code
     * @return string Label of the rule, or the code itself if it is no longer registered.
     */
    public function getLabel(string $code): string
    {
        foreach ($this->getAll() as $rule) {
            if ($rule->getCode() === $code) {
                return $rule->getLabel();
            }
        }
        return $code;
    }
}

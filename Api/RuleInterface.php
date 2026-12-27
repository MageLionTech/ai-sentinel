<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Api;

use MageLion\AiSentinel\Model\Analysis\Evidence;
use MageLion\AiSentinel\Model\Analysis\Finding;

/**
 * Deterministic detector of hard evidence (secret file probes, webshell probes, library user
 * agents...). Registered in the "rules" argument of {@see \MageLion\AiSentinel\Model\Analysis\RulePool}.
 *
 * Rules only raise the severity level: they never block anything by themselves (automatic blocking
 * also requires an AI verdict). Each rule reads its own level and settings from configuration.
 */
interface RuleInterface
{
    /**
     * Returns the stable code of the rule.
     *
     * @return string Stable code, stored with every finding (e.g. "secret_probe").
     */
    public function getCode(): string;

    /**
     * Returns the human-readable name of the rule.
     *
     * @return string Human-readable name for the admin and the emails.
     */
    public function getLabel(): string;

    /**
     * Evaluates the evidence and returns the findings for the matched subjects.
     *
     * @param Evidence $evidence
     * @param array[] $subjects Subjects of the alert, each one with "type" and "value".
     * @return Finding[] Empty when nothing matched or the rule is disabled.
     */
    public function evaluate(Evidence $evidence, array $subjects): array;
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Api;

use MageLion\AiSentinel\Model\Doctor\CheckResult;

/**
 * One section of "magelion:aisentinel:doctor": inspects part of the environment (platform, sources, AI,
 * block backend...) and reports what works, what needs configuring and what is not supported. Registered
 * in the "checks" argument of {@see \MageLion\AiSentinel\Model\Doctor\CheckPool}; another module can add
 * its own (e.g. for a custom block backend or source) or replace one by its key.
 * A check must not change anything: no blocks, no configuration, no AI completions.
 */
interface EnvironmentCheckInterface
{
    /**
     * Returns the title of the check section.
     *
     * @return string Section title.
     */
    public function getLabel(): string;

    /**
     * Runs the checks and returns their results.
     *
     * @param bool $network Whether the check may call external services (AI provider, CDN API...).
     * @return CheckResult[]
     */
    public function run(bool $network): array;
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Api;

use MageLion\AiSentinel\Model\Analysis\Evidence;

/**
 * Turns the stored context of one source's alerts into source-independent evidence for the rules.
 * Registered per source code in the "extractors" argument of
 * {@see \MageLion\AiSentinel\Model\Analysis\EvidenceExtractorPool}. A source without an extractor
 * still gets a severity level (from its priority and condition), only without rule findings.
 *
 * The context is untrusted: the extractor must tolerate any shape and keep only well-formed values.
 */
interface EvidenceExtractorInterface
{
    /**
     * Extracts the evidence from an alert context.
     *
     * @param array $context Decoded alert context, as the source's normalize() stored it.
     * @return Evidence
     */
    public function extract(array $context): Evidence;
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Analysis;

use MageLion\AiSentinel\Api\EvidenceExtractorInterface;

/**
 * Evidence extractors by source code, registered via di.xml.
 */
class EvidenceExtractorPool
{
    /**
     * @param EvidenceExtractorInterface[] $extractors Keyed by source code.
     */
    public function __construct(private readonly array $extractors = [])
    {
    }

    /**
     * Returns the evidence extractor registered for a source.
     *
     * @param string $sourceCode
     * @return EvidenceExtractorInterface|null
     */
    public function get(string $sourceCode): ?EvidenceExtractorInterface
    {
        $extractor = $this->extractors[$sourceCode] ?? null;
        return $extractor instanceof EvidenceExtractorInterface ? $extractor : null;
    }
}

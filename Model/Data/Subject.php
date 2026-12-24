<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Data;

use MageLion\AiSentinel\Api\Data\SubjectInterface;

/**
 * Immutable subject value object.
 */
class Subject implements SubjectInterface
{
    /**
     * @param string $type
     * @param string $value
     */
    public function __construct(
        private readonly string $type,
        private readonly string $value
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getType(): string
    {
        return $this->type;
    }

    /**
     * @inheritDoc
     */
    public function getValue(): string
    {
        return $this->value;
    }
}

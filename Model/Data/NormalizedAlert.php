<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Data;

use MageLion\AiSentinel\Api\Data\NormalizedAlertInterface;
use MageLion\AiSentinel\Api\Data\SubjectInterface;

/**
 * Immutable normalized alert value object.
 */
class NormalizedAlert implements NormalizedAlertInterface
{
    /**
     * @param string $sourceCode
     * @param string $externalId
     * @param string $state
     * @param string|null $title
     * @param string|null $conditionName
     * @param string|null $conditionRef
     * @param string|null $sourcePriority
     * @param string|null $sourceUrl
     * @param string|null $openedAt
     * @param SubjectInterface[] $subjects
     * @param array $context
     * @param string|null $closedAt
     */
    public function __construct(
        private readonly string $sourceCode,
        private readonly string $externalId,
        private readonly string $state,
        private readonly ?string $title = null,
        private readonly ?string $conditionName = null,
        private readonly ?string $conditionRef = null,
        private readonly ?string $sourcePriority = null,
        private readonly ?string $sourceUrl = null,
        private readonly ?string $openedAt = null,
        private readonly array $subjects = [],
        private readonly array $context = [],
        private readonly ?string $closedAt = null
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getSourceCode(): string
    {
        return $this->sourceCode;
    }

    /**
     * @inheritDoc
     */
    public function getExternalId(): string
    {
        return $this->externalId;
    }

    /**
     * @inheritDoc
     */
    public function getState(): string
    {
        return $this->state;
    }

    /**
     * @inheritDoc
     */
    public function getTitle(): ?string
    {
        return $this->title;
    }

    /**
     * @inheritDoc
     */
    public function getConditionName(): ?string
    {
        return $this->conditionName;
    }

    /**
     * @inheritDoc
     */
    public function getConditionRef(): ?string
    {
        return $this->conditionRef;
    }

    /**
     * @inheritDoc
     */
    public function getSourcePriority(): ?string
    {
        return $this->sourcePriority;
    }

    /**
     * @inheritDoc
     */
    public function getSourceUrl(): ?string
    {
        return $this->sourceUrl;
    }

    /**
     * @inheritDoc
     */
    public function getOpenedAt(): ?string
    {
        return $this->openedAt;
    }

    /**
     * @inheritDoc
     */
    public function getClosedAt(): ?string
    {
        return $this->closedAt;
    }

    /**
     * @inheritDoc
     */
    public function getSubjects(): array
    {
        return $this->subjects;
    }

    /**
     * @inheritDoc
     */
    public function getContext(): array
    {
        return $this->context;
    }
}

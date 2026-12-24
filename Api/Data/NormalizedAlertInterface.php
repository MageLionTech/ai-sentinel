<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Api\Data;

/**
 * Source-independent view of one notification: everything after normalization only ever sees this,
 * never the raw payload of a specific tool.
 */
interface NormalizedAlertInterface
{
    public const STATE_OPEN = 'open';
    public const STATE_CLOSED = 'closed';

    /**
     * @return string
     */
    public function getSourceCode(): string;

    /**
     * @return string Stable id of the alert in the source (e.g. the New Relic issue id), shared by
     *     its open and closed notifications.
     */
    public function getExternalId(): string;

    /**
     * @return string One of the STATE_* constants.
     */
    public function getState(): string;

    /**
     * @return string|null
     */
    public function getTitle(): ?string;

    /**
     * @return string|null
     */
    public function getConditionName(): ?string;

    /**
     * @return string|null Condition id in the source.
     */
    public function getConditionRef(): ?string;

    /**
     * @return string|null Priority exactly as the source reports it (e.g. "CRITICAL", "HIGH").
     */
    public function getSourcePriority(): ?string;

    /**
     * @return string|null Link to the alert in the source's UI.
     */
    public function getSourceUrl(): ?string;

    /**
     * @return string|null When the alert opened in the source, "Y-m-d H:i:s" UTC.
     */
    public function getOpenedAt(): ?string;

    /**
     * @return string|null When the source closed the alert, "Y-m-d H:i:s" UTC. Only meaningful for
     *     STATE_CLOSED notifications; null when the source does not say (reception time is used then).
     */
    public function getClosedAt(): ?string;

    /**
     * @return SubjectInterface[]
     */
    public function getSubjects(): array;

    /**
     * @return array Sanitized extra data for analysis (traffic profile, top URLs...), JSON-serializable.
     */
    public function getContext(): array;
}

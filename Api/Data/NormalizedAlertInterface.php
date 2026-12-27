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
     * Returns the code of the source that sent the notification.
     *
     * @return string
     */
    public function getSourceCode(): string;

    /**
     * Returns the id of the alert in the source.
     *
     * @return string Stable id of the alert in the source (e.g. the New Relic issue id), shared by
     *     its open and closed notifications.
     */
    public function getExternalId(): string;

    /**
     * Returns whether the notification opens or closes the alert.
     *
     * @return string One of the STATE_* constants.
     */
    public function getState(): string;

    /**
     * Returns the alert title, if the source provides one.
     *
     * @return string|null
     */
    public function getTitle(): ?string;

    /**
     * Returns the name of the condition that triggered the alert.
     *
     * @return string|null
     */
    public function getConditionName(): ?string;

    /**
     * Returns the id of the triggering condition in the source.
     *
     * @return string|null Condition id in the source.
     */
    public function getConditionRef(): ?string;

    /**
     * Returns the alert priority as reported by the source.
     *
     * @return string|null Priority exactly as the source reports it (e.g. "CRITICAL", "HIGH").
     */
    public function getSourcePriority(): ?string;

    /**
     * Returns the link to the alert in the source's UI.
     *
     * @return string|null Link to the alert in the source's UI.
     */
    public function getSourceUrl(): ?string;

    /**
     * Returns when the alert opened in the source.
     *
     * @return string|null When the alert opened in the source, "Y-m-d H:i:s" UTC.
     */
    public function getOpenedAt(): ?string;

    /**
     * Returns when the source closed the alert.
     *
     * @return string|null When the source closed the alert, "Y-m-d H:i:s" UTC. Only meaningful for
     *     STATE_CLOSED notifications; null when the source does not say (reception time is used then).
     */
    public function getClosedAt(): ?string;

    /**
     * Returns the subjects (IPs...) the alert is about.
     *
     * @return SubjectInterface[]
     */
    public function getSubjects(): array;

    /**
     * Returns the sanitized extra data used for analysis.
     *
     * @return array Sanitized extra data for analysis (traffic profile, top URLs...), JSON-serializable.
     */
    public function getContext(): array;
}

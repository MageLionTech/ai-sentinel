<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Api\Data;

/**
 * Something an alert is about and a later action could apply to: one IP, one TLS fingerprint, one
 * user agent. Decisions are taken per subject, not per alert, because one alert can list several.
 */
interface SubjectInterface
{
    public const TYPE_IP = 'ip';
    public const TYPE_JA3 = 'ja3';
    public const TYPE_JA4 = 'ja4';
    public const TYPE_USER_AGENT = 'user_agent';

    /**
     * Returns the kind of subject.
     *
     * @return string One of the TYPE_* constants.
     */
    public function getType(): string;

    /**
     * Returns the normalized subject value.
     *
     * @return string Normalized value (canonical IP, lowercase fingerprint, trimmed user agent).
     */
    public function getValue(): string;
}

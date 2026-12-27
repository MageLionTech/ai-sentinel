<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Api;

use MageLion\AiSentinel\Api\Data\NormalizedAlertInterface;
use MageLion\AiSentinel\Exception\InvalidPayloadException;

/**
 * Adapter for one monitoring tool that sends alerts to the webhook (New Relic, Elastic APM...).
 * Adding a tool never touches the pipeline: implement this, register it in the source pool via
 * di.xml under a new code, and add a "source_<code>" group to system.xml with the same field ids
 * as the New Relic one (enabled, auth_header, auth_secret, allowed_ips, max_payload_kb).
 *
 * The payload is untrusted input: an implementation must validate every value it keeps (IPs are
 * parsed as IPs, strings are length-capped...) and must never trust it to decide anything by itself.
 */
interface InboundSourceInterface
{
    /**
     * Returns the code of the source.
     *
     * @return string Code the source is registered under; also the "source" segment of the webhook URL.
     */
    public function getCode(): string;

    /**
     * Returns the display name of the source.
     *
     * @return string Human-readable name for admin grids.
     */
    public function getLabel(): string;

    /**
     * Converts a raw webhook payload into a normalized alert.
     *
     * @param array $payload Decoded JSON body, exactly as received.
     * @return NormalizedAlertInterface
     * @throws InvalidPayloadException When the payload lacks what is needed to identify the alert.
     */
    public function normalize(array $payload): NormalizedAlertInterface;
}

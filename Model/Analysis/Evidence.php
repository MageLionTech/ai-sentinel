<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Analysis;

/**
 * Source-independent view of the traffic data attached to an alert, built from its stored context
 * by the source's evidence extractor. Rules only ever read this, so they work with any source.
 *
 * Every string in here comes from the monitored traffic (URLs, user agents), i.e. it is controlled
 * by whoever sent that traffic: match it, count it, show it escaped, never execute or trust it.
 */
class Evidence
{
    /**
     * @param array[] $requests Requested URLs: "ip" (null when the source reports them for all the
     *     traffic, not per IP), "url", "status" (int|null) and "count".
     * @param array[] $profiles Traffic summary per IP: "ip", "requests", "pct_404", "pct_origin" (null when
     *     unknown) and "user_agent" ("" when the IP sent no user agent, null when unknown).
     */
    public function __construct(
        private readonly array $requests = [],
        private readonly array $profiles = []
    ) {
    }

    /**
     * Returns the requested URLs.
     *
     * @return array<int, array{ip: ?string, url: string, status: ?int, count: int}>
     */
    public function getRequests(): array
    {
        return $this->requests;
    }

    /**
     * Returns the traffic summaries per IP.
     *
     * @return array<int, array{ip: string, requests: ?int, pct_404: ?float, pct_origin: ?float, user_agent: ?string}>
     */
    public function getProfiles(): array
    {
        return $this->profiles;
    }
}

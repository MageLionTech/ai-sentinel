<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Verifier\Loki;

use MageLion\AiSentinel\Model\Verifier\AbstractVerifierConfig;

/**
 * Settings of the Loki verification (group "loki_verify").
 */
class LokiConfig extends AbstractVerifierConfig
{
    public const AUTH_BEARER = 'bearer';

    protected const XML_PATH_PREFIX = 'magelion_aisentinel/loki_verify/';
    private const DEFAULT_QUERY = 'sum(count_over_time({job="nginx"} | json client_ip | client_ip="{ip}" [15m]))';

    /**
     * Returns the Loki tenant.
     *
     * @return string Tenant for the X-Scope-OrgID header, '' for none.
     */
    public function getTenant(): string
    {
        return $this->value('tenant');
    }

    /**
     * Returns the Loki bearer token.
     *
     * @return string Decrypted bearer token.
     */
    public function getToken(): string
    {
        return $this->secret('token');
    }

    /**
     * Returns the LogQL query used to count the requests of an IP.
     *
     * @return string LogQL metric query with an {ip} placeholder (the default one if the configured lacks it).
     */
    public function getQuery(): string
    {
        $query = $this->value('query');
        return str_contains($query, '{ip}') ? $query : self::DEFAULT_QUERY;
    }
}

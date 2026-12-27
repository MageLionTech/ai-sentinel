<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Webhook;

use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Network\CidrMatcher;
use Magento\Framework\App\Request\Http;

/**
 * Shared-secret authentication of a webhook delivery, plus the optional sender IP restriction.
 * Fails closed: no header name or no secret configured means nobody is authorized.
 *
 * Tools like New Relic cannot sign their webhook body, so the secret travels in a header over TLS;
 * the comparison is constant-time so the secret cannot be guessed byte by byte from response times.
 */
class RequestAuthenticator
{
    private const BEARER_PREFIX = 'bearer ';

    /**
     * @param Config $config
     * @param CidrMatcher $cidrMatcher
     */
    public function __construct(
        private readonly Config $config,
        private readonly CidrMatcher $cidrMatcher
    ) {
    }

    /**
     * Checks the shared secret of the delivery and the allowed sender IPs of the source.
     *
     * @param string $sourceCode A registered source code.
     * @param Http $request
     * @param string|null $remoteIp
     * @return bool
     */
    public function isAuthorized(string $sourceCode, Http $request, ?string $remoteIp): bool
    {
        $headerName = $this->config->getSourceAuthHeader($sourceCode);
        $secret = $this->config->getSourceAuthSecret($sourceCode);
        if ($headerName === '' || $secret === '') {
            return false;
        }

        $provided = trim((string)$request->getHeader($headerName));
        if (stripos($provided, self::BEARER_PREFIX) === 0) {
            $provided = trim(substr($provided, strlen(self::BEARER_PREFIX)));
        }
        if ($provided === '' || !hash_equals($secret, $provided)) {
            return false;
        }

        $allowedIps = $this->config->getSourceAllowedIps($sourceCode);
        return $allowedIps === []
            || ($remoteIp !== null && $this->cidrMatcher->matchesAny($remoteIp, $allowedIps));
    }
}

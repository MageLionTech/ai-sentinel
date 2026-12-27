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
 * The address the "allowed sender IPs" restriction is checked against.
 *
 * Never the first address of X-Forwarded-For: clients write it themselves, so it would let anyone
 * who knows the secret pretend to be an allowed sender. Only the connection address is used, or the
 * single configured header that the CDN in front of the store sets itself (e.g. Fastly-Client-IP).
 */
class ClientIpResolver
{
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
     * Resolves the client IP from the trusted header or the remote address.
     *
     * @param Http $request
     * @return string|null Canonical address, null when none is valid.
     */
    public function resolve(Http $request): ?string
    {
        $header = $this->config->getClientIpHeader();
        if ($header !== '') {
            // A trusted proxy header may still list several hops: the first one is the client's.
            $value = (string)strtok((string)$request->getHeader($header), ',');
            $ip = $this->cidrMatcher->normalizeIp($value);
            if ($ip !== null) {
                return $ip;
            }
        }
        return $this->cidrMatcher->normalizeIp((string)$request->getServer('REMOTE_ADDR', ''));
    }
}

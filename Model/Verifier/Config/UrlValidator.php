<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Verifier\Config;

/**
 * Base URL of a log backend (Loki, Elasticsearch, OpenSearch): "http(s)://host[:port][/path]",
 * without credentials, query or fragment. Plain http is allowed because these backends usually
 * live on an internal network; credentials go in headers, never in the URL.
 */
class UrlValidator
{
    /**
     * Checks that the URL is http(s) with a host and has no credentials, query or fragment.
     *
     * @param string $url Trimmed URL.
     * @return bool
     */
    public function isValid(string $url): bool
    {
        // phpcs:ignore Magento2.Functions.DiscouragedFunction -- only splits the URL to validate it
        $parts = parse_url($url);
        if ($parts === false) {
            return false;
        }
        $scheme = strtolower((string)($parts['scheme'] ?? ''));
        return in_array($scheme, ['http', 'https'], true)
            && (string)($parts['host'] ?? '') !== ''
            && !isset($parts['user'])
            && !isset($parts['pass'])
            && !isset($parts['query'])
            && !isset($parts['fragment']);
    }
}

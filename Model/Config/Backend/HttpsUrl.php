<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Config\Backend;

use Magento\Framework\App\Config\Value;
use Magento\Framework\Exception\LocalizedException;

/**
 * Base URL of an external API the module sends credentials to: only "https://host[:port][/path]",
 * without credentials, query or fragment. Keeps a configuration-only admin from pointing the
 * module (and its API keys) at an arbitrary or internal host. Local development may allow plain
 * "http://" for localhost only.
 */
class HttpsUrl extends Value
{
    private const LOCAL_HOSTS = ['localhost', '127.0.0.1', '[::1]'];

    /**
     * Validates that the value is an https:// URL (http:// only for local hosts) before saving.
     *
     * @return $this
     * @throws LocalizedException
     */
    public function beforeSave()
    {
        $value = trim((string)$this->getValue());
        if ($value === '') {
            $this->setValue('');
            return parent::beforeSave();
        }
        // phpcs:ignore Magento2.Functions.DiscouragedFunction -- only splits the URL to validate it
        $parts = parse_url($value);
        $host = strtolower((string)($parts['host'] ?? ''));
        $scheme = strtolower((string)($parts['scheme'] ?? ''));
        $valid = $parts !== false
            && $host !== ''
            && ($scheme === 'https' || ($scheme === 'http' && $this->isLocalHost($host)))
            && !isset($parts['user'], $parts['pass'])
            && !isset($parts['query'])
            && !isset($parts['fragment']);
        if (!$valid) {
            throw new LocalizedException(__(
                // phpcs:ignore Generic.Files.LineLength.TooLong
                '"%1" is not allowed: use an https:// URL with a host and an optional path, without credentials, query or fragment.',
                $value
            ));
        }
        $this->setValue($value);
        return parent::beforeSave();
    }

    /**
     * Checks whether the host is a local development host.
     *
     * @param string $host Lowercase.
     * @return bool
     */
    private function isLocalHost(string $host): bool
    {
        return in_array($host, self::LOCAL_HOSTS, true)
            || str_ends_with($host, '.localhost')
            || str_ends_with($host, '.test');
    }
}

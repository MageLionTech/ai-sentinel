<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation\Backend;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\Serialize\Serializer\Json;

/**
 * Keeps the last check() result of a block backend for a while, so the admin pages never wait for
 * the backend. The key includes a fingerprint of the settings: a config change never reuses it.
 */
class CheckCache
{
    private const CACHE_KEY_PREFIX = 'magelion_aisentinel_block_check_';
    private const CACHE_TAG = 'MAGELION_AISENTINEL';
    private const CACHE_LIFETIME = 900;

    /**
     * @param CacheInterface $cache
     * @param Json $json
     */
    public function __construct(
        private readonly CacheInterface $cache,
        private readonly Json $json
    ) {
    }

    /**
     * Returns the cached check result of a backend for these settings, if any.
     *
     * @param string $code Backend code.
     * @param array $settings Settings the result depends on.
     * @return array|null
     */
    public function load(string $code, array $settings): ?array
    {
        $cached = $this->cache->load($this->key($code, $settings));
        if (!$cached) {
            return null;
        }
        $decoded = $this->json->unserialize($cached);
        return is_array($decoded) ? $decoded : null;
    }

    /**
     * Caches the check result of a backend for these settings.
     *
     * @param string $code
     * @param array $settings
     * @param array $result
     * @return void
     */
    public function save(string $code, array $settings, array $result): void
    {
        $this->cache->save(
            $this->json->serialize($result),
            $this->key($code, $settings),
            [self::CACHE_TAG],
            self::CACHE_LIFETIME
        );
    }

    /**
     * Builds the cache key from the backend code and a hash of its settings.
     *
     * @param string $code
     * @param array $settings
     * @return string
     */
    private function key(string $code, array $settings): string
    {
        return self::CACHE_KEY_PREFIX . $code . '_' . hash('sha256', $this->json->serialize($settings));
    }
}

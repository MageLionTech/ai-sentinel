<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Verifier\Elasticsearch;

use MageLion\AiSentinel\Model\Verifier\AbstractVerifierConfig;

/**
 * Settings of the Elasticsearch / OpenSearch verification (group "elasticsearch_verify").
 */
class ElasticsearchConfig extends AbstractVerifierConfig
{
    public const AUTH_API_KEY = 'api_key';

    protected const XML_PATH_PREFIX = 'magelion_aisentinel/elasticsearch_verify/';
    private const DEFAULT_INDEX = 'logs-*';
    private const DEFAULT_IP_FIELD = 'client.ip';
    private const DEFAULT_TIMESTAMP_FIELD = '@timestamp';
    private const DEFAULT_WINDOW_MINUTES = 15;
    private const MAX_WINDOW_MINUTES = 1440;
    // Index names, wildcards, comma lists, "-" exclusions and "cluster:index": never "/", "?", "#" or "..".
    private const INDEX_PATTERN = '/^(?!.*\.\.)[a-z0-9_.*,:+-]+$/';
    private const FIELD_PATTERN = '/^[A-Za-z0-9_@][A-Za-z0-9_.@-]*$/';

    /**
     * Returns the decrypted Elasticsearch API key.
     *
     * @return string Decrypted API key (the base64 "encoded" form).
     */
    public function getApiKey(): string
    {
        return $this->secret('api_key');
    }

    /**
     * Checks whether the TLS certificate of the server is verified.
     *
     * @return bool Only an explicit "No" disables the certificate check.
     */
    public function isTlsVerified(): bool
    {
        return $this->value('verify_tls') !== '0';
    }

    /**
     * Returns the validated index pattern to search, "logs-*" by default.
     *
     * @return string Index pattern safe to put in the URL path, '' if not allowed.
     */
    public function getIndex(): string
    {
        $index = $this->value('index') ?: self::DEFAULT_INDEX;
        return preg_match(self::INDEX_PATTERN, $index) ? $index : '';
    }

    /**
     * Returns the validated name of the client IP field.
     *
     * @return string Field name, '' if not allowed.
     */
    public function getIpField(): string
    {
        return $this->field('ip_field', self::DEFAULT_IP_FIELD);
    }

    /**
     * Returns the validated name of the timestamp field.
     *
     * @return string Field name, '' if not allowed.
     */
    public function getTimestampField(): string
    {
        return $this->field('timestamp_field', self::DEFAULT_TIMESTAMP_FIELD);
    }

    /**
     * Returns the time window of logs counted, in minutes.
     *
     * @return int Minutes of logs counted, 1 to 1440.
     */
    public function getWindowMinutes(): int
    {
        return min(
            self::MAX_WINDOW_MINUTES,
            max(1, (int)$this->value('window_minutes') ?: self::DEFAULT_WINDOW_MINUTES)
        );
    }

    /**
     * Returns a configured field name, or the default, if it is a safe field name.
     *
     * @param string $configField
     * @param string $default
     * @return string
     */
    private function field(string $configField, string $default): string
    {
        $name = $this->value($configField) ?: $default;
        return preg_match(self::FIELD_PATTERN, $name) ? $name : '';
    }
}

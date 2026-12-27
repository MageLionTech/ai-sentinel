<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Verifier;

use MageLion\AiSentinel\Model\Verifier\Config\UrlValidator;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Encryption\EncryptorInterface;

/**
 * Settings shared by the log backend verifiers, read from their own config group (global scope).
 */
abstract class AbstractVerifierConfig
{
    public const AUTH_NONE = 'none';
    public const AUTH_BASIC = 'basic';

    /**
     * Config group path, e.g. "magelion_aisentinel/loki_verify/".
     */
    protected const XML_PATH_PREFIX = '';
    protected const DEFAULT_MIN_REQUESTS = 20;

    /**
     * @param ScopeConfigInterface $scopeConfig
     * @param EncryptorInterface $encryptor
     * @param UrlValidator $urlValidator
     */
    public function __construct(
        protected readonly ScopeConfigInterface $scopeConfig,
        protected readonly EncryptorInterface $encryptor,
        private readonly UrlValidator $urlValidator
    ) {
    }

    /**
     * Tells whether the verifier is enabled.
     *
     * @return bool
     */
    public function isEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(static::XML_PATH_PREFIX . 'enabled');
    }

    /**
     * Tells whether the verifier checks the alerts of a source.
     *
     * @param string|null $sourceCode Source of an alert.
     * @return bool Whether the verifier checks the alerts of that source.
     */
    public function appliesToSource(?string $sourceCode): bool
    {
        return $sourceCode !== null && in_array($sourceCode, $this->getSources(), true);
    }

    /**
     * Returns the configured source codes.
     *
     * @return string[] Source codes the verifier checks.
     */
    public function getSources(): array
    {
        $codes = array_map('trim', explode(',', $this->value('sources')));
        return array_values(array_filter($codes, static fn (string $code): bool => $code !== ''));
    }

    /**
     * Returns the validated base URL of the log backend.
     *
     * @return string Base URL without trailing slash, '' if missing or not allowed.
     */
    public function getUrl(): string
    {
        $url = rtrim($this->value('url'), '/');
        return $url !== '' && $this->urlValidator->isValid($url) ? $url : '';
    }

    /**
     * Returns the configured authentication type.
     *
     * @return string One of the AUTH_* constants of the concrete config.
     */
    public function getAuthType(): string
    {
        return $this->value('auth_type') ?: self::AUTH_NONE;
    }

    /**
     * Returns the username for authentication.
     *
     * @return string
     */
    public function getUsername(): string
    {
        return $this->value('username');
    }

    /**
     * Returns the password for authentication.
     *
     * @return string Decrypted.
     */
    public function getPassword(): string
    {
        return $this->secret('password');
    }

    /**
     * Returns the minimum number of requests the verifier needs.
     *
     * @return int
     */
    public function getMinRequests(): int
    {
        return max(1, (int)$this->value('min_requests') ?: static::DEFAULT_MIN_REQUESTS);
    }

    /**
     * Reads a field of the verifier configuration group.
     *
     * @param string $field
     * @return string Trimmed value of a field of the group.
     */
    protected function value(string $field): string
    {
        return trim((string)$this->scopeConfig->getValue(static::XML_PATH_PREFIX . $field));
    }

    /**
     * Reads and decrypts an encrypted field of the group.
     *
     * @param string $field Field stored with the Encrypted backend model.
     * @return string Decrypted value, '' if not set.
     */
    protected function secret(string $field): string
    {
        $stored = $this->value($field);
        return $stored === '' ? '' : trim($this->encryptor->decrypt($stored));
    }
}

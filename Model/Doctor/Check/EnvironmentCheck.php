<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Doctor\Check;

use MageLion\AiSentinel\Api\EnvironmentCheckInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Doctor\CheckResult;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\ProductMetadataInterface;
use Magento\Framework\App\State;
use Magento\Framework\Module\Manager as ModuleManager;

/**
 * Platform the module runs on: edition, page cache / CDN in front of the store, APM, client IP.
 */
class EnvironmentCheck implements EnvironmentCheckInterface
{
    private const XML_PATH_CACHING_APPLICATION = 'system/full_page_cache/caching_application';
    private const CACHING_APPLICATIONS = ['1' => 'Built-in', '2' => 'Varnish', '42' => 'Fastly'];

    /**
     * @param Config $config
     * @param ProductMetadataInterface $productMetadata
     * @param State $appState
     * @param ModuleManager $moduleManager
     * @param ScopeConfigInterface $scopeConfig
     */
    public function __construct(
        private readonly Config $config,
        private readonly ProductMetadataInterface $productMetadata,
        private readonly State $appState,
        private readonly ModuleManager $moduleManager,
        private readonly ScopeConfigInterface $scopeConfig
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return (string)__('Environment');
    }

    /**
     * @inheritDoc
     */
    public function run(bool $network): array
    {
        $edition = $this->productMetadata->getEdition();
        $platform = in_array($edition, ['Enterprise', 'B2B'], true) ? 'Adobe Commerce' : 'Magento Open Source';
        // phpcs:ignore Magento2.Functions.DiscouragedFunction -- read-only detection of Adobe Commerce Cloud
        if (getenv('MAGENTO_CLOUD_ENVIRONMENT') !== false) {
            $platform .= ' (Adobe Commerce Cloud)';
        }
        $results = [CheckResult::info(
            __('Platform'),
            sprintf('%s %s, %s mode', $platform, $this->productMetadata->getVersion(), $this->appState->getMode())
        )];

        $results[] = $this->config->isEnabled()
            ? CheckResult::ok(__('Module'), __('Enabled.'))
            : CheckResult::fail(
                __('Module'),
                __('Disabled: webhooks are rejected and nothing is processed.'),
                __('Stores > Configuration > MageLion > AiSentinel > General > Enabled.')
            );

        $caching = (string)$this->scopeConfig->getValue(self::XML_PATH_CACHING_APPLICATION);
        $cachingLabel = self::CACHING_APPLICATIONS[$caching] ?? $caching;
        $fastlyModule = $this->moduleManager->isEnabled('Fastly_Cdn');
        $results[] = CheckResult::info(
            __('Page cache / CDN'),
            __(
                'Full page cache: %1. Fastly module (Fastly_Cdn): %2.',
                $cachingLabel,
                $fastlyModule ? __('installed') : __('not installed')
            )
        );

        $results[] = extension_loaded('newrelic')
            ? CheckResult::info(
                __('New Relic APM'),
                __('PHP agent loaded: the "newrelic" source and its verifier can be used.')
            )
            : CheckResult::info(
                __('New Relic APM'),
                __('PHP agent not loaded in this process (the CLI may differ from PHP-FPM).')
            );

        $header = $this->config->getClientIpHeader();
        $behindProxy = $caching !== '1' || $fastlyModule;
        if ($header !== '') {
            $results[] = CheckResult::ok(__('Client IP'), __('Read from the "%1" header.', $header));
        } elseif ($behindProxy) {
            $results[] = CheckResult::warn(
                __('Client IP'),
                __('No client IP header configured while a cache/CDN is in front of the store.'),
                __(
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    'Set General > Client IP header (e.g. Fastly-Client-IP, CF-Connecting-IP, X-Real-IP), or the blocks may target the proxy address.'
                )
            );
        } else {
            $results[] = CheckResult::info(__('Client IP'), __('Connection address (no header configured).'));
        }
        return $results;
    }
}

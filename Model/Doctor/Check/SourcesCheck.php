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
use MageLion\AiSentinel\Model\Source\Pool;
use Magento\Framework\UrlInterface;
use Magento\Store\Model\StoreManagerInterface;
use Throwable;

/**
 * Inbound sources (New Relic, Grafana, Kibana, generic...): enabled, secret set, webhook URL.
 */
class SourcesCheck implements EnvironmentCheckInterface
{
    /**
     * @param Config $config
     * @param Pool $sourcePool
     * @param StoreManagerInterface $storeManager
     */
    public function __construct(
        private readonly Config $config,
        private readonly Pool $sourcePool,
        private readonly StoreManagerInterface $storeManager
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return (string)__('Sources (webhooks)');
    }

    /**
     * @inheritDoc
     */
    public function run(bool $network): array
    {
        $results = [];
        $enabled = 0;
        foreach ($this->sourcePool->getAll() as $code => $source) {
            $label = sprintf('%s (%s)', $source->getLabel(), $code);
            if (!$this->config->isSourceEnabled($code)) {
                $results[] = CheckResult::info($label, __('Disabled.'));
                continue;
            }
            $enabled++;
            if ($this->config->getSourceAuthHeader($code) === '' || $this->config->getSourceAuthSecret($code) === '') {
                $results[] = CheckResult::fail(
                    $label,
                    __('Enabled without an authentication header or secret: every webhook is rejected.'),
                    __('Set the header and the secret of the source, and the same ones in the monitoring tool.')
                );
                continue;
            }
            $allowedIps = $this->config->getSourceAllowedIps($code);
            $results[] = CheckResult::ok(
                $label,
                __(
                    'Enabled. URL: %1. Allowed IPs: %2.',
                    $this->getWebhookUrl($code),
                    $allowedIps ? implode(', ', $allowedIps) : __('any')
                )
            );
        }
        if ($enabled === 0) {
            $results[] = CheckResult::warn(
                __('Sources'),
                __('No source enabled: no alert can arrive.'),
                __('Enable the source of your monitoring tool (New Relic, Grafana, Kibana or the generic JSON one).')
            );
        }
        return $results;
    }

    /**
     * Builds the webhook URL of a source on the default store's base URL.
     *
     * @param string $code
     * @return string
     */
    private function getWebhookUrl(string $code): string
    {
        try {
            $base = $this->storeManager->getStore()->getBaseUrl(UrlInterface::URL_TYPE_WEB);
        } catch (Throwable) {
            $base = '/';
        }
        return rtrim($base, '/') . '/aisentinel/webhook/receive/source/' . $code;
    }
}

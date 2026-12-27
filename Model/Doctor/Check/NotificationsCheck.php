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

/**
 * Email notifications: enabled, recipients, sender and whether Magento sends email at all.
 */
class NotificationsCheck implements EnvironmentCheckInterface
{
    /**
     * @param Config $config
     * @param ScopeConfigInterface $scopeConfig
     */
    public function __construct(
        private readonly Config $config,
        private readonly ScopeConfigInterface $scopeConfig
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return (string)__('Notifications');
    }

    /**
     * @inheritDoc
     */
    public function run(bool $network): array
    {
        if (!$this->config->isNotificationEnabled()) {
            return [
                CheckResult::warn(
                    __('Email'),
                    __('Disabled: alerts and automatic blocks are only visible in the admin.')
                ),
            ];
        }
        $results = [];
        $recipients = $this->config->getNotificationRecipients();
        $results[] = $recipients === []
            ? CheckResult::fail(__('Recipients'), __('No valid recipient.'), __('Set Notifications > Recipients.'))
            : CheckResult::ok(__('Recipients'), implode(', ', $recipients));
        $sender = $this->config->getNotificationSender();
        $senderEmail = (string)$this->scopeConfig->getValue('trans_email/ident_' . $sender . '/email');
        $results[] = $senderEmail === ''
            ? CheckResult::warn(__('Sender'), __('The "%1" store email has no address.', $sender))
            : CheckResult::ok(__('Sender'), sprintf('%s <%s>', $sender, $senderEmail));
        $results[] = $this->scopeConfig->isSetFlag('system/smtp/disable')
            ? CheckResult::fail(
                __('Email communications'),
                __('Disabled in Magento (Advanced > System > Mail Sending Settings).')
            )
            : CheckResult::ok(__('Email communications'), __('Enabled in Magento.'));
        return $results;
    }
}

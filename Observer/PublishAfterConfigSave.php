<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Observer;

use MageLion\AiSentinel\Model\Allowlist\AllowlistManager;
use MageLion\AiSentinel\Model\PathRule\PathRulePublisher;
use Magento\Backend\Model\Auth\Session;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Magento\Framework\Message\ManagerInterface;
use Throwable;

/**
 * After the settings are saved (backend, files, lists...), publishes the path rules and the allowlist
 * to the configured backend, and reports problems.
 */
class PublishAfterConfigSave implements ObserverInterface
{
    /**
     * @param PathRulePublisher $pathRulePublisher
     * @param AllowlistManager $allowlistManager
     * @param ManagerInterface $messageManager
     * @param Session $authSession
     */
    public function __construct(
        private readonly PathRulePublisher $pathRulePublisher,
        private readonly AllowlistManager $allowlistManager,
        private readonly ManagerInterface $messageManager,
        private readonly Session $authSession
    ) {
    }

    /**
     * @inheritDoc
     */
    public function execute(Observer $observer): void
    {
        $actor = 'admin:' . ($this->authSession->getUser()?->getUserName() ?? '-');
        try {
            $result = $this->pathRulePublisher->publish(false, $actor);
            if (!$result['ok']) {
                $this->messageManager->addWarningMessage($result['message']);
            } elseif ($result['changed']) {
                $this->messageManager->addSuccessMessage($result['message']);
            }
            $summary = $this->allowlistManager->sync();
            if ($summary['failed'] > 0) {
                $this->messageManager->addWarningMessage(__(
                    '%1 allowlist entries could not be published to the block backend: see AI Sentinel > Allowlist.',
                    $summary['failed']
                ));
            }
        } catch (Throwable $exception) {
            $this->messageManager->addWarningMessage(__('AI Sentinel: %1', $exception->getMessage()));
        }
    }
}

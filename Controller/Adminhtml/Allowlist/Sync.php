<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Controller\Adminhtml\Allowlist;

use MageLion\AiSentinel\Model\Allowlist\AllowlistManager;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;

/**
 * Checks the backend allowlist and synchronizes it with the module.
 */
class Sync extends Action implements HttpGetActionInterface, HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'MageLion_AiSentinel::allowlist_manage';

    /**
     * @param Context $context
     * @param AllowlistManager $allowlistManager
     */
    public function __construct(
        Context $context,
        private readonly AllowlistManager $allowlistManager
    ) {
        parent::__construct($context);
    }

    /**
     * Runs the check and the synchronization, and reports them.
     *
     * @return ResultInterface
     */
    public function execute(): ResultInterface
    {
        $status = $this->allowlistManager->getStatus(true);
        if ($status['ok'] === false) {
            $this->messageManager->addErrorMessage(__('%1: %2', $status['backend'], $status['detail']));
        } elseif ($status['ok'] === true) {
            $this->messageManager->addSuccessMessage(__('%1: %2', $status['backend'], $status['detail']));
        } else {
            $this->messageManager->addWarningMessage($status['detail']);
        }
        $summary = $this->allowlistManager->sync();
        $this->messageManager->addSuccessMessage(__(
            'Synchronized: %1 published, %2 leftover entries removed, %3 failed, %4 only in the module.',
            $summary['added'],
            $summary['removed'],
            $summary['failed'],
            $summary['local']
        ));
        return $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}

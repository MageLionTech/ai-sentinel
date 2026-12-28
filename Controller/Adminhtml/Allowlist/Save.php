<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Controller\Adminhtml\Allowlist;

use MageLion\AiSentinel\Model\Allowlist\AllowlistManager;
use MageLion\AiSentinel\Model\Storage\AllowlistStorage;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Magento\Framework\Exception\LocalizedException;

/**
 * Adds an address or range to the allowlist (from the allowlist page or from an alert).
 */
class Save extends Action implements HttpPostActionInterface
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
     * Saves the entry, reports the result and redirects back.
     *
     * @return ResultInterface
     */
    public function execute(): ResultInterface
    {
        $request = $this->getRequest();
        $alertId = (int)$request->getParam('alert_id') ?: null;
        $ttlDays = (int)$request->getParam('ttl_days') ?: null;
        try {
            $result = $this->allowlistManager->add(
                (string)$request->getParam('address'),
                (string)$request->getParam('comment'),
                $ttlDays,
                $alertId,
                'admin:' . $this->_auth->getUser()->getUserName()
            );
            $this->messageManager->addSuccessMessage(
                __('%1 is in the allowlist: it is never blocked.', $result['entry']['cidr'])
            );
            if ($result['unblocked'] !== []) {
                $this->messageManager->addSuccessMessage(
                    __('Blocks removed: %1.', implode(', ', $result['unblocked']))
                );
            }
            $status = (string)$result['entry']['sync_status'];
            $status === AllowlistStorage::SYNC_SYNCED
                ? $this->messageManager->addSuccessMessage($result['message'])
                : $this->messageManager->addWarningMessage($result['message']);
        } catch (LocalizedException $exception) {
            $this->messageManager->addErrorMessage($exception->getMessage());
        }
        return $alertId
            ? $this->resultRedirectFactory->create()->setPath('magelion_aisentinel/alert/view', ['id' => $alertId])
            : $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Controller\Adminhtml\Block;

use MageLion\AiSentinel\Model\Mitigation\Backend\BlockBackendPool;
use Magento\Framework\Exception\LocalizedException;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;

/**
 * Re-checks the configured block backend (connection and setup) now (read-only calls) and refreshes the cached result
 * the alert pages use to decide whether to offer the block button.
 */
class Check extends Action implements HttpGetActionInterface, HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'MageLion_AiSentinel::block';

    /**
     * @param Context $context
     * @param BlockBackendPool $blockBackendPool
     */
    public function __construct(
        Context $context,
        private readonly BlockBackendPool $blockBackendPool
    ) {
        parent::__construct($context);
    }

    /**
     * Checks the active block backend, reports each check as a message and redirects back.
     *
     * @return ResultInterface
     */
    public function execute(): ResultInterface
    {
        try {
            $backend = $this->blockBackendPool->getActive();
            $result = $backend->check(false);
        } catch (LocalizedException $exception) {
            $this->messageManager->addErrorMessage($exception->getMessage());
            $result = ['checks' => []];
            $backend = null;
        }
        foreach ($result['checks'] as $check) {
            $message = __('%1 - %2: %3', $backend?->getLabel(), $check['label'], $check['detail']);
            $check['ok']
                ? $this->messageManager->addSuccessMessage($message)
                : $this->messageManager->addErrorMessage($message);
        }
        $alertId = (int)$this->getRequest()->getParam('alert_id');
        return $alertId
            ? $this->resultRedirectFactory->create()->setPath('magelion_aisentinel/alert/view', ['id' => $alertId])
            : $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}

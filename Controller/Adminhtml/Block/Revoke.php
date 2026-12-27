<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Controller\Adminhtml\Block;

use MageLion\AiSentinel\Model\Mitigation\BlockManager;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Magento\Framework\Exception\LocalizedException;

/**
 * Removes one block from its block backend (POST with form key), from the alert detail.
 */
class Revoke extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'MageLion_AiSentinel::block';

    /**
     * @param Context $context
     * @param BlockManager $blockManager
     */
    public function __construct(
        Context $context,
        private readonly BlockManager $blockManager
    ) {
        parent::__construct($context);
    }

    /**
     * Removes a block and redirects back to the alert or the block list.
     *
     * @return ResultInterface
     */
    public function execute(): ResultInterface
    {
        $alertId = (int)$this->getRequest()->getParam('alert_id');
        try {
            $block = $this->blockManager->unblock(
                (int)$this->getRequest()->getParam('id'),
                'admin:' . $this->_auth->getUser()->getUserName()
            );
            $this->messageManager->addSuccessMessage(__('%1 is no longer blocked.', $block['value']));
        } catch (LocalizedException $exception) {
            $this->messageManager->addErrorMessage($exception->getMessage());
        }
        return $alertId
            ? $this->resultRedirectFactory->create()->setPath('magelion_aisentinel/alert/view', ['id' => $alertId])
            : $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}

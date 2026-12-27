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
 * Grid mass action: removes the selected active blocks from their block backend. Only explicitly selected ids
 * are accepted (never "select all" by filter): unblocking is done knowingly.
 */
class MassRevoke extends Action implements HttpPostActionInterface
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
     * Removes the selected blocks and redirects back to the blocks grid.
     *
     * @return ResultInterface
     */
    public function execute(): ResultInterface
    {
        $ids = array_filter(array_map('intval', (array)$this->getRequest()->getParam('selected', [])));
        if ($ids === []) {
            $this->messageManager->addErrorMessage(
                __('Select the blocks to remove (one by one, not with "select all").')
            );
            return $this->resultRedirectFactory->create()->setPath('*/*/index');
        }
        $actor = 'admin:' . $this->_auth->getUser()->getUserName();
        $done = 0;
        foreach ($ids as $id) {
            try {
                $this->blockManager->unblock($id, $actor);
                $done++;
            } catch (LocalizedException $exception) {
                $this->messageManager->addErrorMessage(__('Block #%1: %2', $id, $exception->getMessage()));
            }
        }
        if ($done > 0) {
            $this->messageManager->addSuccessMessage(__('%1 block(s) removed.', $done));
        }
        return $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}

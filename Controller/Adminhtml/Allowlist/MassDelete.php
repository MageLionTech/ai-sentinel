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
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Magento\Framework\Exception\LocalizedException;

/**
 * Removes the selected allowlist entries (from the module and from the backend).
 */
class MassDelete extends Action implements HttpPostActionInterface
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
     * Removes the selected entries and redirects back to the grid.
     *
     * @return ResultInterface
     */
    public function execute(): ResultInterface
    {
        $ids = array_filter(array_map('intval', (array)$this->getRequest()->getParam('selected', [])));
        if ($ids === []) {
            $this->messageManager->addErrorMessage(
                __('Select the entries one by one (not with "select all").')
            );
            return $this->resultRedirectFactory->create()->setPath('*/*/index');
        }
        $actor = 'admin:' . $this->_auth->getUser()->getUserName();
        $done = 0;
        foreach ($ids as $id) {
            try {
                $this->allowlistManager->remove($id, $actor);
                $done++;
            } catch (LocalizedException $exception) {
                $this->messageManager->addErrorMessage(__('Entry #%1: %2', $id, $exception->getMessage()));
            }
        }
        if ($done > 0) {
            $this->messageManager->addSuccessMessage(__('%1 allowlist entries removed.', $done));
        }
        return $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}

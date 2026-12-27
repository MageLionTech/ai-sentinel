<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Controller\Adminhtml\Alert;

use MageLion\AiSentinel\Model\Storage\AlertStorage;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Magento\Framework\View\Result\PageFactory;

/**
 * Alert detail: normalized data, subjects and every raw event received for it.
 */
class View extends Action implements HttpGetActionInterface
{
    public const ADMIN_RESOURCE = 'MageLion_AiSentinel::alerts';

    /**
     * @param Context $context
     * @param PageFactory $pageFactory
     * @param AlertStorage $alertStorage
     */
    public function __construct(
        Context $context,
        private readonly PageFactory $pageFactory,
        private readonly AlertStorage $alertStorage
    ) {
        parent::__construct($context);
    }

    /**
     * Renders the alert detail page, or redirects to the grid if the alert does not exist.
     *
     * @return ResultInterface
     */
    public function execute(): ResultInterface
    {
        $alertId = (int)$this->getRequest()->getParam('id');
        $alert = $alertId > 0 ? $this->alertStorage->load($alertId) : null;
        if ($alert === null) {
            $this->messageManager->addErrorMessage(__('This alert no longer exists.'));
            return $this->resultRedirectFactory->create()->setPath('*/*/index');
        }
        $page = $this->pageFactory->create();
        $page->setActiveMenu('MageLion_AiSentinel::alerts');
        $page->getConfig()->getTitle()->prepend(__('Alert #%1', $alertId));
        return $page;
    }
}

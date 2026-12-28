<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Controller\Adminhtml\Pathrule;

use MageLion\AiSentinel\Model\Storage\PathRuleStorage;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Magento\Framework\View\Result\PageFactory;

/**
 * New or edit path rule form.
 */
class Edit extends Action implements HttpGetActionInterface
{
    public const ADMIN_RESOURCE = 'MageLion_AiSentinel::path_rules_manage';

    /**
     * @param Context $context
     * @param PageFactory $pageFactory
     * @param PathRuleStorage $storage
     */
    public function __construct(
        Context $context,
        private readonly PageFactory $pageFactory,
        private readonly PathRuleStorage $storage
    ) {
        parent::__construct($context);
    }

    /**
     * Renders the form.
     *
     * @return ResultInterface
     */
    public function execute(): ResultInterface
    {
        $ruleId = (int)$this->getRequest()->getParam('id');
        if ($ruleId && $this->storage->load($ruleId) === null) {
            $this->messageManager->addErrorMessage(__('Path rule #%1 does not exist.', $ruleId));
            return $this->resultRedirectFactory->create()->setPath('*/*/index');
        }
        $page = $this->pageFactory->create();
        $page->setActiveMenu('MageLion_AiSentinel::path_rules');
        $page->getConfig()->getTitle()->prepend(
            $ruleId ? __('AI Sentinel - Edit Path Rule #%1', $ruleId) : __('AI Sentinel - New Path Rule')
        );
        return $page;
    }
}

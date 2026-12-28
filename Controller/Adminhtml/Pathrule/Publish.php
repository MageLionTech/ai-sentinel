<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Controller\Adminhtml\Pathrule;

use MageLion\AiSentinel\Model\PathRule\PathRulePublisher;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;

/**
 * Publishes the path rules now, even if the backend looks up to date.
 */
class Publish extends Action implements HttpGetActionInterface, HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'MageLion_AiSentinel::path_rules_manage';

    /**
     * @param Context $context
     * @param PathRulePublisher $publisher
     */
    public function __construct(
        Context $context,
        private readonly PathRulePublisher $publisher
    ) {
        parent::__construct($context);
    }

    /**
     * Publishes and reports the result.
     *
     * @return ResultInterface
     */
    public function execute(): ResultInterface
    {
        $result = $this->publisher->publish(true, 'admin:' . $this->_auth->getUser()->getUserName());
        $result['ok']
            ? $this->messageManager->addSuccessMessage($result['message'])
            : $this->messageManager->addErrorMessage($result['message']);
        return $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}

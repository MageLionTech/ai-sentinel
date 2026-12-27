<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Controller\Adminhtml\Block;

use MageLion\AiSentinel\Exception\BlockConfirmationRequiredException;
use MageLion\AiSentinel\Model\Mitigation\BlockManager;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Magento\Framework\Exception\LocalizedException;

/**
 * Blocks an address, or a rule (bot name, user agent, fingerprint, path), in the configured block backend
 * from the alert detail (POST with form key). All checks are in BlockManager: this only passes the form on.
 */
class Apply extends Action implements HttpPostActionInterface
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
     * Applies the address or rule block posted from the form and redirects back.
     *
     * @return ResultInterface
     */
    public function execute(): ResultInterface
    {
        $request = $this->getRequest();
        $alertId = (int)$request->getParam('alert_id') ?: null;
        $actor = 'admin:' . $this->_auth->getUser()->getUserName();
        try {
            $block = $request->getParam('rule_kind')
                ? $this->blockManager->blockRule(
                    (string)$request->getParam('rule_kind'),
                    (string)$request->getParam('rule_value'),
                    (int)$request->getParam('ttl'),
                    $alertId,
                    (string)$request->getParam('reason'),
                    $actor,
                    (bool)$request->getParam('confirm')
                )
                : $this->blockManager->block(
                    (string)$request->getParam('address'),
                    (int)$request->getParam('ttl'),
                    $alertId,
                    (string)$request->getParam('reason'),
                    $actor,
                    (bool)$request->getParam('confirm')
                );
            $this->messageManager->addSuccessMessage(__(
                '%1 is blocked in %2 until %3 UTC (block #%4).',
                $block['value'],
                $this->blockManager->getBackend()->getLabel(),
                $block['expires_at'],
                $block['mitigation_id']
            ));
        } catch (BlockConfirmationRequiredException $exception) {
            $this->messageManager->addWarningMessage($exception->getMessage());
        } catch (LocalizedException $exception) {
            $this->messageManager->addErrorMessage($exception->getMessage());
        }
        return $alertId
            ? $this->resultRedirectFactory->create()->setPath('magelion_aisentinel/alert/view', ['id' => $alertId])
            : $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}

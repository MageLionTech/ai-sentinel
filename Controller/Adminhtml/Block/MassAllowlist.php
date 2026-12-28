<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Controller\Adminhtml\Block;

use MageLion\AiSentinel\Model\Allowlist\AllowlistManager;
use MageLion\AiSentinel\Model\Mitigation\Backend\BlockBackendPool;
use MageLion\AiSentinel\Model\Storage\MitigationStorage;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Magento\Framework\Exception\LocalizedException;

/**
 * Adds the addresses of the selected blocks to the allowlist (which also removes the blocks).
 */
class MassAllowlist extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'MageLion_AiSentinel::allowlist_manage';

    /**
     * @param Context $context
     * @param MitigationStorage $mitigationStorage
     * @param BlockBackendPool $backendPool
     * @param AllowlistManager $allowlistManager
     */
    public function __construct(
        Context $context,
        private readonly MitigationStorage $mitigationStorage,
        private readonly BlockBackendPool $backendPool,
        private readonly AllowlistManager $allowlistManager
    ) {
        parent::__construct($context);
    }

    /**
     * Allowlists the selected addresses and redirects back to the blocks grid.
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
        $ipTargets = array_map(static fn($backend): string => $backend->getIpTarget(), $this->backendPool->getAll());
        $actor = 'admin:' . $this->_auth->getUser()->getUserName();
        foreach ($this->mitigationStorage->loadMany($ids) as $id => $block) {
            if (!in_array($block['target'], $ipTargets, true)) {
                $this->messageManager->addErrorMessage(
                    __('Block #%1 is a rule, not an address: it cannot be allowlisted.', $id)
                );
                continue;
            }
            try {
                $result = $this->allowlistManager->add(
                    (string)$block['value'],
                    (string)__('Allowlisted from block #%1', $id),
                    null,
                    $block['alert_id'] ? (int)$block['alert_id'] : null,
                    $actor
                );
                $this->messageManager->addSuccessMessage(__(
                    '%1 is in the allowlist (%2 block(s) removed). %3',
                    $result['entry']['cidr'],
                    count($result['unblocked']),
                    $result['message']
                ));
            } catch (LocalizedException $exception) {
                $this->messageManager->addErrorMessage(__('Block #%1: %2', $id, $exception->getMessage()));
            }
        }
        return $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}

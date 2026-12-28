<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Controller\Adminhtml\Pathrule;

use MageLion\AiSentinel\Model\Audit\AuditLogger;
use MageLion\AiSentinel\Model\PathRule\PathRulePublisher;
use MageLion\AiSentinel\Model\Storage\PathRuleStorage;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;

/**
 * Disables the selected path rules and publishes the rest.
 */
class MassDisable extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'MageLion_AiSentinel::path_rules_manage';

    /**
     * @param Context $context
     * @param PathRuleStorage $storage
     * @param PathRulePublisher $publisher
     * @param AuditLogger $auditLogger
     */
    public function __construct(
        Context $context,
        private readonly PathRuleStorage $storage,
        private readonly PathRulePublisher $publisher,
        private readonly AuditLogger $auditLogger
    ) {
        parent::__construct($context);
    }

    /**
     * Applies the change to the selected rules, publishes them and redirects back to the grid.
     *
     * @return ResultInterface
     */
    public function execute(): ResultInterface
    {
        $ids = array_filter(array_map('intval', (array)$this->getRequest()->getParam('selected', [])));
        if ($ids === []) {
            $this->messageManager->addErrorMessage(__('Select the rules one by one (not with "select all").'));
            return $this->resultRedirectFactory->create()->setPath('*/*/index');
        }
        $actor = 'admin:' . $this->_auth->getUser()->getUserName();
        $done = 0;
        foreach ($ids as $id) {
            $rule = $this->storage->load($id);
            if ($rule === null) {
                continue;
            }
            $this->storage->save(['rule_id' => $id, 'is_active' => 0, 'updated_by' => mb_substr($actor, 0, 128)]);
            $this->auditLogger->log(
                'path_rule.disabled',
                sprintf('Path rule #%d "%s" disabled by %s', $id, $rule['name'], $actor),
                AuditLogger::ENTITY_PATH_RULE,
                $id,
                [],
                $actor
            );
            $done++;
        }
        $this->messageManager->addSuccessMessage(__('%1 path rule(s) disabled.', $done));
        $result = $this->publisher->publish(false, $actor);
        $result['ok']
            ? $this->messageManager->addSuccessMessage($result['message'])
            : $this->messageManager->addWarningMessage($result['message']);
        return $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}

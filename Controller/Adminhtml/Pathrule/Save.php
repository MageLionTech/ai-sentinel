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
use MageLion\AiSentinel\Model\PathRule\PathRuleValidator;
use MageLion\AiSentinel\Model\Storage\PathRuleStorage;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Magento\Framework\Exception\LocalizedException;

/**
 * Validates and saves a path rule, then publishes the rules.
 */
class Save extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'MageLion_AiSentinel::path_rules_manage';

    /**
     * @param Context $context
     * @param PathRuleStorage $storage
     * @param PathRuleValidator $validator
     * @param PathRulePublisher $publisher
     * @param AuditLogger $auditLogger
     */
    public function __construct(
        Context $context,
        private readonly PathRuleStorage $storage,
        private readonly PathRuleValidator $validator,
        private readonly PathRulePublisher $publisher,
        private readonly AuditLogger $auditLogger
    ) {
        parent::__construct($context);
    }

    /**
     * Saves the rule and redirects to the grid (or back to the form on error).
     *
     * @return ResultInterface
     */
    public function execute(): ResultInterface
    {
        $request = $this->getRequest();
        $ruleId = (int)$request->getParam('rule_id');
        $actor = 'admin:' . $this->_auth->getUser()->getUserName();
        $data = [
            'name' => (string)$request->getParam('name'),
            'match_type' => (string)$request->getParam('match_type'),
            'pattern' => (string)$request->getParam('pattern'),
            'exclude_pattern' => (string)$request->getParam('exclude_pattern'),
            'case_insensitive' => (int)$request->getParam('case_insensitive'),
            'allowlist_exempt' => (int)$request->getParam('allowlist_exempt') === 1 ? 1 : 0,
        ];
        try {
            $rule = $this->validator->validate($data, $this->publisher->getBackend());
            $ruleId = $this->storage->save([
                'rule_id' => $ruleId ?: null,
                'name' => mb_substr($rule['name'], 0, 255),
                'match_type' => $rule['match_type'],
                'pattern' => $rule['pattern'],
                'exclude_pattern' => $rule['exclude_pattern'],
                'case_insensitive' => $rule['case_insensitive'],
                'allowlist_exempt' => $data['allowlist_exempt'],
                'is_active' => (int)$request->getParam('is_active'),
                'comment' => mb_substr(trim((string)$request->getParam('comment')), 0, 255) ?: null,
                'updated_by' => mb_substr($actor, 0, 128),
            ]);
        } catch (LocalizedException $exception) {
            $this->messageManager->addErrorMessage($exception->getMessage());
            $this->_getSession()->setData('magelion_aisentinel_path_rule_form', $data + [
                'is_active' => (int)$request->getParam('is_active'),
                'comment' => (string)$request->getParam('comment'),
            ]);
            return $this->resultRedirectFactory->create()->setPath('*/*/edit', $ruleId ? ['id' => $ruleId] : []);
        }
        $this->auditLogger->log(
            'path_rule.saved',
            sprintf(
                'Path rule #%d "%s" (%s %s, %s) saved by %s',
                $ruleId,
                $rule['name'],
                $rule['match_type'],
                $rule['pattern'],
                $data['allowlist_exempt'] ? 'allowlist skips it' : 'everyone',
                $actor
            ),
            AuditLogger::ENTITY_PATH_RULE,
            $ruleId,
            [],
            $actor
        );
        $this->messageManager->addSuccessMessage(__('Path rule #%1 saved.', $ruleId));
        $result = $this->publisher->publish(false, $actor);
        $result['ok']
            ? $this->messageManager->addSuccessMessage($result['message'])
            : $this->messageManager->addWarningMessage($result['message']);
        return $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\ViewModel;

use MageLion\AiSentinel\Api\BlockBackendInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\PathRule\PathRulePublisher;
use MageLion\AiSentinel\Model\Storage\PathRuleStorage;
use MageLion\AiSentinel\Ui\Component\Listing\Column\PathRuleMatchOptions;
use MageLion\AiSentinel\Ui\Component\Listing\Column\PathRuleScopeOptions;
use Magento\Backend\Model\Session;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\UrlInterface;
use Magento\Framework\View\Element\Block\ArgumentInterface;

/**
 * Path rules pages: publication status and the edit form.
 */
class PathRulePanel implements ArgumentInterface
{
    /**
     * @param Config $config
     * @param PathRulePublisher $publisher
     * @param PathRuleStorage $storage
     * @param PathRuleMatchOptions $matchOptions
     * @param PathRuleScopeOptions $scopeOptions
     * @param RequestInterface $request
     * @param Session $session
     * @param UrlInterface $urlBuilder
     */
    public function __construct(
        private readonly Config $config,
        private readonly PathRulePublisher $publisher,
        private readonly PathRuleStorage $storage,
        private readonly PathRuleMatchOptions $matchOptions,
        private readonly PathRuleScopeOptions $scopeOptions,
        private readonly RequestInterface $request,
        private readonly Session $session,
        private readonly UrlInterface $urlBuilder
    ) {
    }

    /**
     * Describes the publication: enabled, backend, last result.
     *
     * @return array{enabled: bool, backend: string|null, supported: bool, state: array, active: int, everyone: int}
     */
    public function getStatus(): array
    {
        $backend = $this->publisher->getBackend();
        $active = $this->storage->findActive();
        return [
            'enabled' => $this->config->isPathRulesEnabled(),
            'block_enabled' => $this->config->isBlockEnabled(),
            'backend' => $backend instanceof BlockBackendInterface ? $backend->getLabel() : null,
            'supported' => $backend !== null,
            'state' => $this->publisher->getState(),
            'active' => count($active),
            'everyone' => count(array_filter($active, fn(array $rule): bool => !(int)$rule['allowlist_exempt'])),
            'settings_url' => $this->urlBuilder->getUrl(
                'adminhtml/system_config/edit',
                ['section' => 'magelion_aisentinel', '_fragment' => 'magelion_aisentinel_path_rules-link']
            ),
        ];
    }

    /**
     * Returns the rule being edited (or the values of a failed save, or the defaults of a new rule).
     *
     * @return array
     */
    public function getRule(): array
    {
        $ruleId = (int)$this->request->getParam('id');
        $rule = $ruleId ? (array)$this->storage->load($ruleId) : [];
        $failed = $this->session->getData('magelion_aisentinel_path_rule_form', true);
        return (is_array($failed) ? $failed : []) + $rule + [
            'rule_id' => null,
            'name' => '',
            'match_type' => PathRuleStorage::MATCH_PREFIX,
            'pattern' => '',
            'exclude_pattern' => '',
            'case_insensitive' => 1,
            'allowlist_exempt' => 1,
            'is_active' => 1,
            'comment' => '',
        ];
    }

    /**
     * Returns the match type options.
     *
     * @return array
     */
    public function getMatchOptions(): array
    {
        return $this->matchOptions->toOptionArray();
    }

    /**
     * Returns the options of who a rule blocks.
     *
     * @return array
     */
    public function getScopeOptions(): array
    {
        return $this->scopeOptions->toOptionArray();
    }

    /**
     * Returns the URL the form posts to.
     *
     * @return string
     */
    public function getSaveUrl(): string
    {
        return $this->urlBuilder->getUrl('magelion_aisentinel/pathrule/save');
    }

    /**
     * Returns the URL of the grid.
     *
     * @return string
     */
    public function getBackUrl(): string
    {
        return $this->urlBuilder->getUrl('magelion_aisentinel/pathrule/index');
    }
}

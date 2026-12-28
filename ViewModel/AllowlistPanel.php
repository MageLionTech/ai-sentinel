<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\ViewModel;

use MageLion\AiSentinel\Model\Allowlist\AllowlistManager;
use MageLion\AiSentinel\Model\Storage\AllowlistStorage;
use Magento\Framework\AuthorizationInterface;
use Magento\Framework\UrlInterface;
use Magento\Framework\View\Element\Block\ArgumentInterface;

/**
 * Allowlist page: where entries are published, counters and the add form.
 */
class AllowlistPanel implements ArgumentInterface
{
    /**
     * @param AllowlistManager $allowlistManager
     * @param AllowlistStorage $storage
     * @param AuthorizationInterface $authorization
     * @param UrlInterface $urlBuilder
     */
    public function __construct(
        private readonly AllowlistManager $allowlistManager,
        private readonly AllowlistStorage $storage,
        private readonly AuthorizationInterface $authorization,
        private readonly UrlInterface $urlBuilder
    ) {
    }

    /**
     * Describes where the allowlist is published (no remote call).
     *
     * @return array
     */
    public function getStatus(): array
    {
        return $this->allowlistManager->getStatus();
    }

    /**
     * Returns the number of entries by publication status.
     *
     * @return array<string, int>
     */
    public function getCounts(): array
    {
        return $this->storage->countBySyncStatus();
    }

    /**
     * Tells whether the admin user may add and remove entries.
     *
     * @return bool
     */
    public function canManage(): bool
    {
        return $this->authorization->isAllowed('MageLion_AiSentinel::allowlist_manage');
    }

    /**
     * Returns the URL the add form posts to.
     *
     * @return string
     */
    public function getSaveUrl(): string
    {
        return $this->urlBuilder->getUrl('magelion_aisentinel/allowlist/save');
    }

    /**
     * Returns the duration options of a new entry.
     *
     * @return array<int, \Magento\Framework\Phrase>
     */
    public function getTtlOptions(): array
    {
        return [
            0 => __('Permanent'),
            7 => __('%1 days', 7),
            30 => __('%1 days', 30),
            90 => __('%1 days', 90),
            365 => __('%1 days', 365),
        ];
    }
}

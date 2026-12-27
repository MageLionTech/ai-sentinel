<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Config\Backend;

use MageLion\AiSentinel\Helper\Config;
use Magento\Framework\App\Cache\TypeListInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Config\Value;
use Magento\Framework\Data\Collection\AbstractDb;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Model\Context;
use Magento\Framework\Model\ResourceModel\AbstractResource;
use Magento\Framework\Registry;

/**
 * Comma-separated notification recipients: rejects the value if any address is invalid (a typo
 * would silently lose security emails) and saves it normalized.
 */
class EmailList extends Value
{
    /**
     * @param Context $context
     * @param Registry $registry
     * @param ScopeConfigInterface $config
     * @param TypeListInterface $cacheTypeList
     * @param Config $moduleConfig
     * @param AbstractResource|null $resource
     * @param AbstractDb|null $resourceCollection
     * @param array $data
     */
    public function __construct(
        Context $context,
        Registry $registry,
        ScopeConfigInterface $config,
        TypeListInterface $cacheTypeList,
        private readonly Config $moduleConfig,
        ?AbstractResource $resource = null,
        ?AbstractDb $resourceCollection = null,
        array $data = []
    ) {
        parent::__construct($context, $registry, $config, $cacheTypeList, $resource, $resourceCollection, $data);
    }

    /**
     * Validates the email list and saves it normalized.
     *
     * @return $this
     * @throws LocalizedException
     */
    public function beforeSave()
    {
        $invalid = [];
        $emails = $this->moduleConfig->parseEmailList((string)$this->getValue(), $invalid);
        if ($invalid !== []) {
            throw new LocalizedException(__('"%1" is not a valid email address.', implode('", "', $invalid)));
        }
        $this->setValue(implode(', ', $emails));
        return parent::beforeSave();
    }
}

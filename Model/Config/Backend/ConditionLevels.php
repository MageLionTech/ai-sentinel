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
 * "text = level" lines: rejects the value if any line cannot be parsed or names an unknown level.
 */
class ConditionLevels extends Value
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
     * Rejects the value when any condition level line is invalid.
     *
     * @return $this
     * @throws LocalizedException
     */
    public function beforeSave()
    {
        $invalid = [];
        $this->moduleConfig->parseConditionLevels((string)$this->getValue(), $invalid);
        if ($invalid !== []) {
            throw new LocalizedException(__(
                'Invalid line (expected "text = info|low|medium|high|critical"): %1',
                implode(' | ', $invalid)
            ));
        }
        return parent::beforeSave();
    }
}

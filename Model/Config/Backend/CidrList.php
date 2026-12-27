<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Config\Backend;

use MageLion\AiSentinel\Model\Network\CidrMatcher;
use Magento\Framework\App\Cache\TypeListInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Config\Value;
use Magento\Framework\Data\Collection\AbstractDb;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Model\Context;
use Magento\Framework\Model\ResourceModel\AbstractResource;
use Magento\Framework\Registry;

/**
 * Rejects the whole list if any entry is not a valid IP/CIDR, instead of silently dropping it:
 * a typo in a security restriction should be noticed when saving, not discovered later.
 * Saves the list normalized, one entry per line.
 */
class CidrList extends Value
{
    /**
     * @param Context $context
     * @param Registry $registry
     * @param ScopeConfigInterface $config
     * @param TypeListInterface $cacheTypeList
     * @param CidrMatcher $cidrMatcher
     * @param AbstractResource|null $resource
     * @param AbstractDb|null $resourceCollection
     * @param array $data
     */
    public function __construct(
        Context $context,
        Registry $registry,
        ScopeConfigInterface $config,
        TypeListInterface $cacheTypeList,
        private readonly CidrMatcher $cidrMatcher,
        ?AbstractResource $resource = null,
        ?AbstractDb $resourceCollection = null,
        array $data = []
    ) {
        parent::__construct($context, $registry, $config, $cacheTypeList, $resource, $resourceCollection, $data);
    }

    /**
     * Validates every IP/CIDR entry and saves the list normalized, one per line.
     *
     * @return $this
     * @throws LocalizedException
     */
    public function beforeSave()
    {
        $entries = preg_split('/[\s,]+/', (string)$this->getValue(), -1, PREG_SPLIT_NO_EMPTY) ?: [];
        $normalized = [];
        foreach ($entries as $entry) {
            $cidr = $this->cidrMatcher->normalizeCidr($entry);
            if ($cidr === null) {
                throw new LocalizedException(__('"%1" is not a valid IP address or CIDR range.', $entry));
            }
            $normalized[$cidr] = $cidr;
        }
        $this->setValue(implode("\n", $normalized));
        return parent::beforeSave();
    }
}

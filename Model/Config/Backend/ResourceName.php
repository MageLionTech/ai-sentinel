<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Config\Backend;

use Magento\Framework\App\Config\Value;
use Magento\Framework\Exception\LocalizedException;

/**
 * Name of an edge resource (ACL, dictionary, IP set, include file) that the mitigation guides paste
 * into commands and configuration snippets: only letters, digits and . _ / -. Nothing an admin types
 * here can break out of a shell command or a configuration line another admin copies.
 */
class ResourceName extends Value
{
    /**
     * Validates the resource name before saving.
     *
     * @return $this
     * @throws LocalizedException
     */
    public function beforeSave()
    {
        $value = trim((string)$this->getValue());
        if ($value !== '' && preg_match('#^[A-Za-z0-9/][A-Za-z0-9._/-]{0,127}$#', $value) !== 1) {
            throw new LocalizedException(__(
                '"%1" is not a valid resource name: use only letters, digits and . _ / - (up to 128 characters).',
                $value
            ));
        }
        $this->setValue($value);
        return parent::beforeSave();
    }
}

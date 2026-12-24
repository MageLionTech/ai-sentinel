<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Logger;

use Magento\Framework\Logger\Handler\Base;

/**
 * Own log file, so webhook rejections and processing errors don't get mixed into system.log.
 * Self-contained: no dependency on any other module's logger.
 */
class Handler extends Base
{
    /**
     * @var string
     */
    protected $fileName = '/var/log/aisentinel.log';
}

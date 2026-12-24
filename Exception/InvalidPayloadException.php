<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Exception;

use Magento\Framework\Exception\LocalizedException;

/**
 * The body is not something the module can store or the source can normalize. Never retried:
 * the same bytes would fail the same way.
 */
class InvalidPayloadException extends LocalizedException
{
}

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
 * The AI provider could not be reached or returned something unusable.
 */
class LlmException extends LocalizedException
{
}

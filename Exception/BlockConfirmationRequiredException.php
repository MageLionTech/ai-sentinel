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
 * A block that a human can still decide to apply, but only after confirming a warning (e.g. the
 * address placed orders recently). Never used for hard safeguards (allowlist, private ranges).
 */
class BlockConfirmationRequiredException extends LocalizedException
{
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Exception;

/**
 * The body exceeds the configured size limit of its source (answered with 413).
 */
class PayloadTooLargeException extends InvalidPayloadException
{
}

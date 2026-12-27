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
 * A block backend (Fastly, nginx, Cloudflare...) could not read or write its blocklist.
 */
class BlockBackendException extends LocalizedException
{
    /**
     * HTTP status of the failed API call, 0 when there was no answer (or no HTTP API at all).
     *
     * @var int
     */
    private int $httpStatus = 0;

    /**
     * Sets the HTTP status of the failed API call.
     *
     * @param int $status
     * @return $this
     */
    public function setHttpStatus(int $status): self
    {
        $this->httpStatus = $status;
        return $this;
    }

    /**
     * Returns the HTTP status of the failed API call.
     *
     * @return int
     */
    public function getHttpStatus(): int
    {
        return $this->httpStatus;
    }
}

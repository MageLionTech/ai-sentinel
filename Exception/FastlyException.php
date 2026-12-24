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
 * The Fastly API could not be reached, refused the request or answered something unexpected.
 */
class FastlyException extends LocalizedException
{
    /**
     * @var int HTTP status of the answer (0 when there was none).
     */
    private int $httpStatus = 0;

    /**
     * @param int $status
     * @return $this
     */
    public function setHttpStatus(int $status): self
    {
        $this->httpStatus = $status;
        return $this;
    }

    /**
     * @return int
     */
    public function getHttpStatus(): int
    {
        return $this->httpStatus;
    }
}

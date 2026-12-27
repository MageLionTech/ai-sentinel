<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Doctor;

use InvalidArgumentException;
use MageLion\AiSentinel\Api\EnvironmentCheckInterface;

/**
 * The doctor sections, in report order (the order of the "checks" argument in di.xml).
 */
class CheckPool
{
    /**
     * @param EnvironmentCheckInterface[] $checks Keyed by code.
     */
    public function __construct(private readonly array $checks = [])
    {
        foreach ($checks as $code => $check) {
            if (!$check instanceof EnvironmentCheckInterface) {
                throw new InvalidArgumentException(sprintf(
                    'Doctor check "%s" must implement %s.',
                    $code,
                    EnvironmentCheckInterface::class
                ));
            }
        }
    }

    /**
     * Returns the registered environment checks keyed by code.
     *
     * @return EnvironmentCheckInterface[]
     */
    public function getAll(): array
    {
        return $this->checks;
    }
}

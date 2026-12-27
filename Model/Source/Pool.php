<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Source;

use MageLion\AiSentinel\Api\InboundSourceInterface;
use InvalidArgumentException;

/**
 * Registry of inbound sources, filled via di.xml ("sources" argument, item name = source code).
 */
class Pool
{
    private const CODE_PATTERN = '/^[a-z0-9_]{1,32}$/';

    /**
     * @param InboundSourceInterface[] $sources
     */
    public function __construct(private readonly array $sources = [])
    {
        foreach ($this->sources as $code => $source) {
            if (!$source instanceof InboundSourceInterface) {
                throw new InvalidArgumentException(sprintf(
                    'AI Sentinel source "%s" must implement %s.',
                    $code,
                    InboundSourceInterface::class
                ));
            }
            if (!preg_match(self::CODE_PATTERN, (string)$code) || $source->getCode() !== $code) {
                throw new InvalidArgumentException(sprintf(
                    'AI Sentinel source "%s" must be registered under its own code, matching %s.',
                    $code,
                    self::CODE_PATTERN
                ));
            }
        }
    }

    /**
     * Returns the source registered with the given code.
     *
     * @param string $code Untrusted (e.g. from the URL): only an exact registered code resolves.
     * @return InboundSourceInterface|null
     */
    public function get(string $code): ?InboundSourceInterface
    {
        return $this->sources[$code] ?? null;
    }

    /**
     * Returns every registered source.
     *
     * @return InboundSourceInterface[]
     */
    public function getAll(): array
    {
        return $this->sources;
    }
}

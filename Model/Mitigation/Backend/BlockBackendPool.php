<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation\Backend;

use MageLion\AiSentinel\Api\BlockBackendInterface;
use MageLion\AiSentinel\Helper\Config;
use Magento\Framework\Exception\LocalizedException;

/**
 * Block backends registered in di.xml (item name = code). The configured one receives the new
 * blocks; blocks already written by another one (the backend was changed) are still expired and
 * revoked through the backend that owns their target.
 */
class BlockBackendPool
{
    /**
     * @param Config $config
     * @param BlockBackendInterface[] $backends
     */
    public function __construct(
        private readonly Config $config,
        private readonly array $backends = []
    ) {
    }

    /**
     * Returns the block backend selected in the configuration.
     *
     * @return BlockBackendInterface The configured backend.
     * @throws LocalizedException When the configured code is not registered.
     */
    public function getActive(): BlockBackendInterface
    {
        return $this->get($this->config->getBlockBackend());
    }

    /**
     * Returns the registered block backend with the given code.
     *
     * @param string $code
     * @return BlockBackendInterface
     * @throws LocalizedException
     */
    public function get(string $code): BlockBackendInterface
    {
        $backend = $this->backends[$code] ?? null;
        if (!$backend instanceof BlockBackendInterface) {
            throw new LocalizedException(__('The block backend "%1" is not available.', $code));
        }
        return $backend;
    }

    /**
     * Finds the registered backend that writes blocks to the given target.
     *
     * @param string $target Stored target of a block.
     * @return BlockBackendInterface|null The backend that writes that target.
     */
    public function getByTarget(string $target): ?BlockBackendInterface
    {
        foreach ($this->getAll() as $backend) {
            if ($backend->getIpTarget() === $target || $backend->getRuleTarget() === $target) {
                return $backend;
            }
        }
        return null;
    }

    /**
     * Returns every registered block backend.
     *
     * @return BlockBackendInterface[] By code.
     */
    public function getAll(): array
    {
        return array_filter($this->backends, static fn($backend): bool => $backend instanceof BlockBackendInterface);
    }

    /**
     * Returns the backend options for the configuration source model.
     *
     * @return array<string, string> Label by code, for the configuration.
     */
    public function getOptions(): array
    {
        return array_map(static fn(BlockBackendInterface $backend): string => $backend->getLabel(), $this->getAll());
    }
}

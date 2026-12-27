<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation;

use MageLion\AiSentinel\Api\MitigationPlaybookInterface;

/**
 * Mitigation playbooks by platform code, registered via di.xml.
 */
class PlaybookPool
{
    /**
     * @param MitigationPlaybookInterface[] $playbooks Keyed by code.
     */
    public function __construct(private readonly array $playbooks = [])
    {
    }

    /**
     * Returns the playbook registered with the given platform code, if any.
     *
     * @param string $code
     * @return MitigationPlaybookInterface|null
     */
    public function get(string $code): ?MitigationPlaybookInterface
    {
        $playbook = $this->playbooks[$code] ?? null;
        return $playbook instanceof MitigationPlaybookInterface ? $playbook : null;
    }

    /**
     * Returns every registered playbook.
     *
     * @return MitigationPlaybookInterface[]
     */
    public function getAll(): array
    {
        return array_filter(
            $this->playbooks,
            static fn($playbook): bool => $playbook instanceof MitigationPlaybookInterface
        );
    }
}

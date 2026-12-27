<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Api;

/**
 * Extra check an automatic block must pass, e.g. asking the monitoring tool whether the alert and
 * the traffic really exist (protection against a forged webhook if its secret leaked). Registered in
 * the "verifiers" argument of {@see \MageLion\AiSentinel\Model\AutoBlock\AutoBlockPolicy}.
 * A verifier that cannot answer must refuse: automatic blocking fails closed. An alert that no
 * registered verifier supports is never blocked automatically: the evidence of the webhook alone is
 * not enough, because whoever knows its secret authors that evidence.
 */
interface AutoBlockVerifierInterface
{
    /**
     * Tells whether this verifier can check the alerts of the given alert's source.
     *
     * @param array $alert Alert row.
     * @return bool Whether this verifier can check the alerts of that source (and is configured to).
     */
    public function supports(array $alert): bool;

    /**
     * Checks whether the subject of the alert may be blocked automatically.
     *
     * @param array $alert Alert row.
     * @param array $subject Subject row (an IP).
     * @return string|null Why the address must not be blocked automatically, or null to allow it.
     */
    public function verify(array $alert, array $subject): ?string;
}

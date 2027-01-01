<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Api;

use MageLion\AiSentinel\Exception\BlockBackendException;
use Magento\Framework\Exception\LocalizedException;

/**
 * Optional capability of a block backend (BlockBackendInterface): blocking requests by path with the
 * module's path rules (exact path, prefix or regular expression, with an optional exclusion).
 *
 * The whole set of active rules is always published at once (Fastly dynamic VCL snippet, nginx map file,
 * Cloudflare custom WAF rule), together with a fingerprint of it, so publishing is idempotent and the cron
 * can tell when the backend drifted. A backend only ever replaces the object it manages.
 */
interface PathRuleBackendInterface
{
    /**
     * Checks that path rules can be published and would be applied (no cache).
     *
     * @return array{ok: bool, detail: string, published_hash: string|null} "published_hash" is the
     *     fingerprint of what is published now, null when nothing (or something unknown) is.
     */
    public function checkPathRules(): array;

    /**
     * Refuses a rule the backend cannot apply as written (e.g. unsupported regex syntax).
     *
     * @param array $rule Path rule row: match_type, pattern, exclude_pattern, case_insensitive.
     * @return void
     * @throws LocalizedException
     */
    public function validatePathRule(array $rule): void;

    /**
     * Publishes the whole set of active rules, replacing what was published before.
     *
     * Each rule row says in "allowlist_exempt" whether allowlisted addresses skip it (1) or it applies to
     * everyone (0), so one set can mix both.
     *
     * @param array[] $rules Active path rule rows (may be empty: then nothing is blocked by path).
     * @param bool $exemptAllowlist Default for rows without "allowlist_exempt" (kept for compatibility).
     * @param string $hash Fingerprint of the set, stored with it in the backend.
     * @return void
     * @throws BlockBackendException
     * @throws LocalizedException
     */
    public function publishPathRules(array $rules, bool $exemptAllowlist, string $hash): void;
}

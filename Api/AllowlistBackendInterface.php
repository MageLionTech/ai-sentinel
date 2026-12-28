<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Api;

use MageLion\AiSentinel\Exception\BlockBackendException;

/**
 * Optional capability of a block backend (BlockBackendInterface): an allowlist of addresses the backend
 * never blocks (Fastly allowlist ACL, nginx geo file, Cloudflare IP list).
 *
 * The module's allowlist table is the source of truth: AllowlistManager publishes every entry to the
 * backend of the configured block backend, marked "aisentinel-allow:<id> ...", and the cron adds what is
 * missing and removes what is left over. A backend must only ever modify or delete entries carrying that
 * mark. Backends that do not implement it still honour the allowlist inside the module (it is never
 * blocked), but not at the edge for blocks made by hand or by other tools.
 */
interface AllowlistBackendInterface
{
    /**
     * Checks the backend allowlist (no cache).
     *
     * @return array{ok: bool, name: string, id: string|null, detail: string} "id" identifies the list in
     *     the backend (ACL id, file path, list id); null when it is not ready.
     */
    public function checkAllowlist(): array;

    /**
     * Adds an address or range to the backend allowlist.
     *
     * @param string $containerId As returned by checkAllowlist().
     * @param string $cidr Canonical "ip/prefix".
     * @param string $mark Mark of the entry ("aisentinel-allow:<id> ...").
     * @return string Id of the new entry in the backend.
     * @throws BlockBackendException
     */
    public function addAllowlistEntry(string $containerId, string $cidr, string $mark): string;

    /**
     * Removes an entry written by the module from the backend allowlist.
     *
     * @param string $containerId
     * @param string $entryId
     * @return bool False if it did not exist anymore.
     * @throws BlockBackendException
     */
    public function removeAllowlistEntry(string $containerId, string $entryId): bool;

    /**
     * Lists the entries of the backend allowlist.
     *
     * @param string $containerId
     * @return array[] Every entry: {id, cidr, mark}. Entries without the module's mark are listed too.
     * @throws BlockBackendException
     */
    public function listAllowlistEntries(string $containerId): array;
}

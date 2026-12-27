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
 * Where blocks are applied: an edge (Fastly, Cloudflare), a web server (nginx)... Implementations are
 * registered in di.xml (MageLion\AiSentinel\Model\Mitigation\Backend\BlockBackendPool, item name =
 * code) and selected in the configuration; a project can add its own from an extension module.
 *
 * The backend only reads and writes its blocklist. Everything else (safeguards, allowlist, recent
 * orders, TTL, the module's record, audit, expiry, reconciliation) is done by BlockManager, the same
 * for every backend. Each entry written carries the mark given by BlockManager ("aisentinel:<id> ..."):
 * a backend must only ever modify or delete entries carrying it.
 */
interface BlockBackendInterface
{
    public const SCOPE_IP = 'ip';
    public const SCOPE_RULES = 'rules';

    /**
     * Returns the backend code.
     *
     * @return string Code it is registered and configured with.
     */
    public function getCode(): string;

    /**
     * Returns the human-readable backend name.
     *
     * @return string Human name ("Fastly", "nginx"...), used in messages.
     */
    public function getLabel(): string;

    /**
     * Tells whether the backend settings are filled in.
     *
     * @return bool Whether its credentials / settings are filled in (no remote call).
     */
    public function isConfigured(): bool;

    /**
     * Returns the target stored for IP blocks.
     *
     * @return string Target stored in the module's block record for IP blocks (e.g. "fastly_acl").
     */
    public function getIpTarget(): string;

    /**
     * Returns the target for rule blocks, if supported.
     *
     * @return string|null Target for rule blocks (user agent, bot name, fingerprint, path), or null
     *     when the backend can only block addresses.
     */
    public function getRuleTarget(): ?string;

    /**
     * Checks that a block written now would really block.
     *
     * Checks credentials, that the list exists and that something reads it. Read-only. The result is
     * cached for the admin pages; blocking always re-checks.
     *
     * @param bool $useCache
     * @return array{ok: bool, rules_ok: bool, checked_at: string, checks: array[]} Each check:
     *     {label, ok, detail, scope} with scope "common", "ip" or "rules". Backends may add their own
     *     keys (container ids...), passed back to the methods below.
     */
    public function check(bool $useCache = true): array;

    /**
     * Returns the cached result of the last check.
     *
     * @return array|null Last check() result, if still cached (never calls the backend).
     */
    public function getCachedCheck(): ?array;

    /**
     * Backend-side protection: refuses an address the backend's own allowlist protects.
     *
     * @param array $target As returned by BlockSafeguards::normalize().
     * @param array $check Result of check(false).
     * @return void
     * @throws LocalizedException When it must never be blocked.
     */
    public function assertAddressAllowed(array $target, array $check): void;

    /**
     * Returns the list (container) the blocks of a scope go to.
     *
     * @param string $scope self::SCOPE_IP or self::SCOPE_RULES.
     * @param array|null $check Result of check(false); null for a dry run (only the name is needed).
     * @return array{name: string, id: string|null} Name and id of the list the blocks go to.
     */
    public function getContainer(string $scope, ?array $check): array;

    /**
     * Adds an address entry to the backend list.
     *
     * @param string $containerId
     * @param array $target As returned by BlockSafeguards::normalize().
     * @param string $mark Ownership mark to store with the entry.
     * @return string Id of the new entry (used later to remove it).
     * @throws BlockBackendException
     */
    public function addAddress(string $containerId, array $target, string $mark): string;

    /**
     * Adds a rule entry to the backend list.
     *
     * @param string $containerId
     * @param string $key Rule key (BlockRule: "uatoken:...", "path:..."...).
     * @param string $mark
     * @return string Id of the new entry.
     * @throws BlockBackendException
     */
    public function addRule(string $containerId, string $key, string $mark): string;

    /**
     * Removes an entry from the backend list.
     *
     * @param string $target Stored target of the block.
     * @param string $containerId
     * @param string $entryId
     * @return bool False if it was already gone.
     * @throws BlockBackendException
     */
    public function remove(string $target, string $containerId, string $entryId): bool;

    /**
     * Every entry currently in the backend lists, for the reconciliation.
     *
     * @return array<int, array{
     *     target: string,
     *     container_id: string,
     *     entries: array<int, array{id: string, mark: string}>
     * }>
     * @throws BlockBackendException
     */
    public function listEntries(): array;
}

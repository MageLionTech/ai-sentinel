<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation\Backend;

use MageLion\AiSentinel\Api\AllowlistBackendInterface;
use MageLion\AiSentinel\Api\BlockBackendInterface;
use MageLion\AiSentinel\Api\PathRuleBackendInterface;
use MageLion\AiSentinel\Exception\BlockBackendException;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Allowlist\AllowlistManager;
use MageLion\AiSentinel\Model\Mitigation\BlockManager;
use MageLion\AiSentinel\Model\Mitigation\Backend\Nginx\ManagedFile;
use MageLion\AiSentinel\Model\Storage\PathRuleStorage;

/**
 * nginx blocking through a file of "geo" entries ("<cidr> 1; # aisentinel:<id> ..."), included by a
 * "geo" block of the nginx configuration that answers 403 to the addresses it lists:
 *
 *     geo $remote_addr $aisentinel_blocked { default 0; include /path/nginx-blocklist*.conf; }
 *     if ($aisentinel_blocked) { return 403; }
 *
 * PHP cannot reload nginx (another user, often another container or host), so something next to
 * nginx must watch the file, run "nginx -t" and reload, and then touch "<file>.applied" to confirm
 * it (see the module documentation for a docker sidecar and a systemd unit). The check fails when
 * the file changed and nginx did not confirm it in time: a list nobody loads blocks nothing.
 *
 * Only lines carrying the module's mark are ever changed; lines written by hand are kept as they are.
 * Rule blocks (user agent, fingerprint...) are not supported: only addresses.
 *
 * Allowlist: a second "geo" file ($aisentinel_allowed). Path rules: a "map" file of regular expressions on
 * $uri ($aisentinel_path_blocked: 1 = allowlisted addresses skip it, 2 = applies to every address), rewritten
 * as a whole on every change. The nginx configuration combines the three variables (see the documentation).
 */
class NginxBackend implements BlockBackendInterface, AllowlistBackendInterface, PathRuleBackendInterface
{
    public const CODE = 'nginx';
    public const TARGET = 'nginx_geo';
    public const APPLIED_SUFFIX = ManagedFile::APPLIED_SUFFIX;

    private const HEADER = "# Managed by MageLion AI Sentinel: lines with an \"aisentinel:\" mark "
        . "are added and removed\n"
        . "# automatically. Lines without it are never touched. Format: <ip or cidr> 1; # <mark>\n";
    private const ALLOWLIST_HEADER = "# Managed by MageLion AI Sentinel (allowlist): lines with an "
        . "\"aisentinel-allow:\" mark are added and\n"
        . "# removed from the admin (AI Sentinel > Allowlist). Lines without it are never touched.\n";
    private const PATH_RULES_HEADER = "# Managed by MageLion AI Sentinel (path rules): "
        . "rewritten as a whole from the admin\n"
        . "# (AI Sentinel > Path Rules). Do not edit: changes are lost.\n"
        . "# 1 = allowlisted addresses skip the rule, 2 = it applies to everyone.\n";
    private const HASH_PREFIX = '# aisentinel-hash: ';
    private const LINE_PATTERN = '/^\s*([0-9a-fA-F:.]+(?:\/\d{1,3})?)\s+1\s*;\s*(?:#\s*(.*))?$/';

    /**
     * @param Config $config
     * @param CheckCache $checkCache
     * @param ManagedFile $managedFile
     */
    public function __construct(
        private readonly Config $config,
        private readonly CheckCache $checkCache,
        private readonly ManagedFile $managedFile
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return self::CODE;
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return 'nginx';
    }

    /**
     * @inheritDoc
     */
    public function isConfigured(): bool
    {
        return $this->config->getNginxBlocklistFile() !== '';
    }

    /**
     * @inheritDoc
     */
    public function getIpTarget(): string
    {
        return self::TARGET;
    }

    /**
     * @inheritDoc
     */
    public function getRuleTarget(): ?string
    {
        return null;
    }

    /**
     * @inheritDoc
     */
    public function check(bool $useCache = true): array
    {
        if ($useCache && ($cached = $this->getCachedCheck()) !== null) {
            return $cached;
        }
        $result = CheckResult::finish($this->run(), false);
        $this->checkCache->save(self::CODE, $this->settings(), $result);
        return $result;
    }

    /**
     * @inheritDoc
     */
    public function getCachedCheck(): ?array
    {
        return $this->checkCache->load(self::CODE, $this->settings());
    }

    // phpcs:disable Magento2.CodeAnalysis.EmptyBlock -- intentionally empty: nothing to check on this backend
    /**
     * @inheritDoc
     */
    public function assertAddressAllowed(array $target, array $check): void
    {
        // No allowlist on the nginx side: the module's allowlist and safeguards already apply.
    }
    // phpcs:enable Magento2.CodeAnalysis.EmptyBlock

    /**
     * @inheritDoc
     */
    public function getContainer(string $scope, ?array $check): array
    {
        $file = $this->config->getNginxBlocklistFile();
        return ['name' => $this->managedFile->fileName($file), 'id' => $file];
    }

    /**
     * @inheritDoc
     */
    public function addAddress(string $containerId, array $target, string $mark): string
    {
        $cidr = (string)$target['cidr'];
        $this->managedFile->rewrite($containerId, self::HEADER, function (array $lines) use ($cidr, $mark): array {
            $kept = [];
            foreach ($lines as $line) {
                $entry = $this->parseLine($line);
                if ($entry !== null && $this->normalizeCidr($entry['id']) === $this->normalizeCidr($cidr)) {
                    if (!$this->isOwned($entry['mark'])) {
                        throw new BlockBackendException(
                            __('%1 is already in the nginx blocklist file, added by hand.', $cidr)
                        );
                    }
                    continue;
                }
                $kept[] = $line;
            }
            $kept[] = sprintf('%s 1; # %s', $cidr, $this->cleanMark($mark));
            return $kept;
        });
        return $cidr;
    }

    /**
     * @inheritDoc
     */
    public function addRule(string $containerId, string $key, string $mark): string
    {
        throw new BlockBackendException(__('nginx blocking only supports IP addresses.'));
    }

    /**
     * @inheritDoc
     */
    public function remove(string $target, string $containerId, string $entryId): bool
    {
        return $this->removeOwnedLine($containerId, self::HEADER, $entryId, BlockManager::COMMENT_PREFIX);
    }

    /**
     * @inheritDoc
     */
    public function listEntries(): array
    {
        $file = $this->config->getNginxBlocklistFile();
        if ($file === '' || !$this->managedFile->exists($file)) {
            return [];
        }
        return [['target' => self::TARGET, 'container_id' => $file, 'entries' => $this->readEntries($file)]];
    }

    /**
     * @inheritDoc
     */
    public function checkAllowlist(): array
    {
        $file = $this->config->getNginxAllowlistFile();
        $result = ['ok' => false, 'name' => $file === '' ? '-' : $this->managedFile->fileName($file), 'id' => null];
        if ($file === '') {
            return $result + ['detail' => (string)__('The nginx allowlist file setting is not valid.')];
        }
        $failed = $this->managedFile->checkWritable($file, (string)__('Allowlist file'), self::ALLOWLIST_HEADER)
            ?? $this->failedOrNull($this->managedFile->checkReload($file, $this->config->getNginxReloadMaxDelay()));
        if ($failed !== null) {
            return $result + ['detail' => $failed['detail']];
        }
        return ['ok' => true, 'name' => $result['name'], 'id' => $file, 'detail' => (string)__(
            '%1 is writable and nginx loaded it (%2 address(es)).',
            $file,
            count($this->readEntries($file))
        )];
    }

    /**
     * @inheritDoc
     */
    public function addAllowlistEntry(string $containerId, string $cidr, string $mark): string
    {
        $this->managedFile->rewrite(
            $containerId,
            self::ALLOWLIST_HEADER,
            function (array $lines) use ($cidr, $mark): array {
                $kept = array_values(array_filter($lines, function (string $line) use ($cidr): bool {
                    $entry = $this->parseLine($line);
                    return $entry === null || $this->normalizeCidr($entry['id']) !== $this->normalizeCidr($cidr)
                        || !$this->isOwned($entry['mark'], AllowlistManager::MARK_PREFIX);
                }));
                $kept[] = sprintf('%s 1; # %s', $cidr, $this->cleanMark($mark));
                return $kept;
            }
        );
        return $cidr;
    }

    /**
     * @inheritDoc
     */
    public function removeAllowlistEntry(string $containerId, string $entryId): bool
    {
        return $this->removeOwnedLine($containerId, self::ALLOWLIST_HEADER, $entryId, AllowlistManager::MARK_PREFIX);
    }

    /**
     * @inheritDoc
     */
    public function listAllowlistEntries(string $containerId): array
    {
        if (!$this->managedFile->exists($containerId)) {
            return [];
        }
        return array_map(
            static fn(array $entry): array => $entry + ['cidr' => $entry['id']],
            $this->readEntries($containerId)
        );
    }

    /**
     * @inheritDoc
     */
    public function checkPathRules(): array
    {
        $file = $this->config->getNginxPathRulesFile();
        if ($file === '') {
            return [
                'ok' => false,
                'detail' => (string)__('The nginx path rules file setting is not valid.'),
                'published_hash' => null,
            ];
        }
        $failed = $this->managedFile->checkWritable($file, (string)__('Path rules file'), self::PATH_RULES_HEADER)
            ?? $this->failedOrNull($this->managedFile->checkReload($file, $this->config->getNginxReloadMaxDelay()));
        $hash = null;
        foreach ($this->managedFile->exists($file) ? $this->managedFile->readLines($file) : [] as $line) {
            if (str_starts_with($line, self::HASH_PREFIX)) {
                $hash = trim(substr($line, strlen(self::HASH_PREFIX)));
            }
        }
        return $failed !== null
            ? ['ok' => false, 'detail' => $failed['detail'], 'published_hash' => $hash]
            : [
                'ok' => true,
                'detail' => (string)__('%1 is writable and nginx loaded it.', $file),
                'published_hash' => $hash,
            ];
    }

    /**
     * @inheritDoc
     */
    public function validatePathRule(array $rule): void
    {
        // nginx uses PCRE, like the module's own validation: nothing else to refuse.
        $this->buildMapKey($rule);
    }

    /**
     * @inheritDoc
     */
    public function publishPathRules(array $rules, bool $exemptAllowlist, string $hash): void
    {
        $file = $this->config->getNginxPathRulesFile();
        if ($file === '') {
            throw new BlockBackendException(__('The nginx path rules file setting is not valid.'));
        }
        $lines = [self::HASH_PREFIX . $hash];
        foreach ($rules as $rule) {
            $lines[] = sprintf('# #%d %s', (int)$rule['rule_id'], $this->cleanMark((string)$rule['name']));
            // 1: allowlisted addresses skip the rule, 2: it applies to everyone (see the nginx map in the docs).
            $exempt = (bool)($rule['allowlist_exempt'] ?? $exemptAllowlist);
            $lines[] = sprintf('%s %d;', $this->buildMapKey($rule), $exempt ? 1 : 2);
        }
        $this->managedFile->replace($file, self::PATH_RULES_HEADER . implode("\n", $lines) . "\n");
    }

    /**
     * Removes the line of an entry written by the module.
     *
     * @param string $file
     * @param string $header
     * @param string $entryId Address of the line.
     * @param string $markPrefix Only lines whose mark starts with it are removed.
     * @return bool Whether the line existed.
     * @throws BlockBackendException
     */
    private function removeOwnedLine(string $file, string $header, string $entryId, string $markPrefix): bool
    {
        $existed = false;
        $this->managedFile->rewrite($file, $header, function (array $lines) use ($entryId, $markPrefix, &$existed) {
            $filter = function (string $line) use ($entryId, $markPrefix, &$existed): bool {
                $entry = $this->parseLine($line);
                if ($entry !== null && $entry['id'] === $entryId && $this->isOwned($entry['mark'], $markPrefix)) {
                    $existed = true;
                    return false;
                }
                return true;
            };
            return array_values(array_filter($lines, $filter));
        });
        return $existed;
    }

    /**
     * Checks that the blocklist file can be written and that nginx reloads it.
     *
     * @return array
     */
    private function run(): array
    {
        $file = $this->config->getNginxBlocklistFile();
        $result = CheckResult::start(['file' => $file]);
        if ($file === '') {
            $result['checks'][] = CheckResult::fail(
                __('Blocklist file'),
                __(
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    'No nginx blocklist file is configured (it must be an absolute path, or relative to the Magento root, ending in ".conf").'
                )
            );
            return $result;
        }
        $failed = $this->managedFile->checkWritable($file, (string)__('Blocklist file'), self::HEADER);
        if ($failed !== null) {
            $result['checks'][] = $failed;
            return $result;
        }
        $result['checks'][] = CheckResult::pass(
            __('Blocklist file'),
            __('%1 is writable (%2 address(es) listed).', $file, count($this->readEntries($file)))
        );
        $result['checks'][] = $this->managedFile->checkReload($file, $this->config->getNginxReloadMaxDelay());
        return $result;
    }

    /**
     * Builds the "map" key (a regular expression on $uri) of a path rule.
     *
     * @param array $rule Path rule row.
     * @return string Quoted key: "~^...$" or "~*^...$" when the case is ignored.
     * @throws BlockBackendException When the rule cannot be written safely.
     */
    private function buildMapKey(array $rule): string
    {
        $pattern = (string)$rule['pattern'];
        $regex = match ((string)$rule['match_type']) {
            PathRuleStorage::MATCH_EXACT => '^' . preg_quote($pattern, null) . '$',
            PathRuleStorage::MATCH_PREFIX => '^' . preg_quote($pattern, null),
            default => $pattern,
        };
        $exclude = trim((string)($rule['exclude_pattern'] ?? ''));
        if ($exclude !== '') {
            // One expression: the exclusion and the rule are both checked from the start of the path.
            $regex = '^(?!.*?(?:' . $exclude . '))(?=.*?(?:' . $regex . '))';
        }
        if (preg_match('/[\x00-\x1f\x7f]/', $regex)) {
            throw new BlockBackendException(__('Path rules cannot contain control characters.'));
        }
        $quoted = str_replace(['\\', '"'], ['\\\\', '\\"'], $regex);
        return sprintf('"%s%s"', empty($rule['case_insensitive']) ? '~' : '~*', $quoted);
    }

    /**
     * Reads the address entries of a geo file.
     *
     * @param string $file
     * @return array[] Entries: {id, mark}.
     * @throws BlockBackendException
     */
    private function readEntries(string $file): array
    {
        $entries = [];
        foreach ($this->managedFile->readLines($file) as $line) {
            $entry = $this->parseLine($line);
            if ($entry !== null) {
                $entries[] = $entry;
            }
        }
        return $entries;
    }

    /**
     * Returns the check when it failed.
     *
     * @param array $check
     * @return array|null
     */
    private function failedOrNull(array $check): ?array
    {
        return $check['ok'] ? null : $check;
    }

    /**
     * Normalizes an IP or CIDR so equivalent notations compare equal.
     *
     * @param string $value IP or CIDR as written in the file.
     * @return string Canonical "ip/prefix", so that "192.0.2.1" and "192.0.2.1/32" match.
     */
    private function normalizeCidr(string $value): string
    {
        [$ip, $prefix] = array_pad(explode('/', strtolower(trim($value)), 2), 2, null);
        $packed = filter_var($ip, FILTER_VALIDATE_IP) === false ? false : inet_pton($ip);
        if ($packed === false) {
            return strtolower(trim($value));
        }
        return inet_ntop($packed) . '/' . ($prefix ?? (strlen($packed) === 4 ? '32' : '128'));
    }

    /**
     * Parses an address entry line of a geo file.
     *
     * @param string $line
     * @return array{id: string, mark: string}|null The entry, when the line is an address entry.
     */
    private function parseLine(string $line): ?array
    {
        return preg_match(self::LINE_PATTERN, $line, $matches)
            ? ['id' => $matches[1], 'mark' => trim($matches[2] ?? '')]
            : null;
    }

    /**
     * Checks whether an entry mark was written by this module.
     *
     * @param string $mark
     * @param string $prefix Mark prefix of the kind of entry.
     * @return bool
     */
    private function isOwned(string $mark, string $prefix = BlockManager::COMMENT_PREFIX): bool
    {
        return str_starts_with($mark, $prefix);
    }

    /**
     * Collapses the line breaks of a mark into spaces.
     *
     * @param string $mark
     * @return string The mark on a single line.
     */
    private function cleanMark(string $mark): string
    {
        return trim((string)preg_replace('/[\r\n]+/', ' ', $mark));
    }

    /**
     * Returns the settings the cached check depends on.
     *
     * @return array
     */
    private function settings(): array
    {
        return [$this->config->getNginxBlocklistFile(), $this->config->getNginxReloadMaxDelay()];
    }
}

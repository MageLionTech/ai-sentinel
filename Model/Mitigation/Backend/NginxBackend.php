<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation\Backend;

use MageLion\AiSentinel\Api\BlockBackendInterface;
use MageLion\AiSentinel\Exception\BlockBackendException;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Mitigation\BlockManager;
use Magento\Framework\Exception\FileSystemException;
use Magento\Framework\Filesystem\Driver\File;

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
 * Rule blocks (user agent, path...) are not supported: only addresses.
 */
class NginxBackend implements BlockBackendInterface
{
    public const CODE = 'nginx';
    public const TARGET = 'nginx_geo';
    public const APPLIED_SUFFIX = '.applied';

    private const HEADER = "# Managed by MageLion AI Sentinel: lines with an \"aisentinel:\" mark "
        . "are added and removed\n"
        . "# automatically. Lines without it are never touched. Format: <ip or cidr> 1; # <mark>\n";
    private const LINE_PATTERN = '/^\s*([0-9a-fA-F:.]+(?:\/\d{1,3})?)\s+1\s*;\s*(?:#\s*(.*))?$/';

    /**
     * @param Config $config
     * @param CheckCache $checkCache
     * @param File $fileDriver
     */
    public function __construct(
        private readonly Config $config,
        private readonly CheckCache $checkCache,
        private readonly File $fileDriver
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
        return ['name' => $this->fileName($file), 'id' => $file];
    }

    /**
     * @inheritDoc
     */
    public function addAddress(string $containerId, array $target, string $mark): string
    {
        $cidr = (string)$target['cidr'];
        $this->rewrite($containerId, function (array $lines) use ($cidr, $mark): array {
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
        $existed = false;
        $this->rewrite($containerId, function (array $lines) use ($entryId, &$existed): array {
            return array_values(array_filter($lines, function (string $line) use ($entryId, &$existed): bool {
                $entry = $this->parseLine($line);
                if ($entry !== null && $entry['id'] === $entryId && $this->isOwned($entry['mark'])) {
                    $existed = true;
                    return false;
                }
                return true;
            }));
        });
        return $existed;
    }

    /**
     * @inheritDoc
     */
    public function listEntries(): array
    {
        $file = $this->config->getNginxBlocklistFile();
        if ($file === '' || !$this->exists($file)) {
            return [];
        }
        $entries = [];
        foreach ($this->readLines($file) as $line) {
            $entry = $this->parseLine($line);
            if ($entry !== null) {
                $entries[] = $entry;
            }
        }
        return [['target' => self::TARGET, 'container_id' => $file, 'entries' => $entries]];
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
        $directory = $this->fileDriver->getParentDirectory($file);
        if (!$this->ensureDirectory($directory)) {
            $result['checks'][] = CheckResult::fail(
                __('Blocklist file'),
                __('The directory %1 does not exist and could not be created.', $directory)
            );
            return $result;
        }
        if (!$this->exists($file)) {
            try {
                $this->rewrite($file, static fn(array $lines): array => $lines);
            } catch (BlockBackendException $exception) {
                $result['checks'][] = CheckResult::fail(__('Blocklist file'), $exception->getMessage());
                return $result;
            }
        }
        if (!$this->isWritable($file) || !$this->isWritable($directory)) {
            $result['checks'][] = CheckResult::fail(
                __('Blocklist file'),
                __('PHP cannot write %1 (or its directory).', $file)
            );
            return $result;
        }
        $result['checks'][] = CheckResult::pass(
            __('Blocklist file'),
            __('%1 is writable (%2 address(es) listed).', $file, count($this->listEntries()[0]['entries'] ?? []))
        );
        $result['checks'][] = $this->checkReload($file);
        return $result;
    }

    /**
     * Checks that nginx has loaded the current version of the blocklist file.
     *
     * @param string $file
     * @return array The reload check: nginx confirmed (by touching "<file>.applied") the current list.
     */
    private function checkReload(string $file): array
    {
        $changed = $this->modifiedAt($file);
        $applied = $this->modifiedAt($file . self::APPLIED_SUFFIX);
        $maxDelay = $this->config->getNginxReloadMaxDelay();
        if ($applied === 0) {
            return CheckResult::fail(__('nginx reload'), __(
                // phpcs:ignore Generic.Files.LineLength.TooLong
                'nginx never confirmed loading the list (%1 does not exist): set up the reload watcher and include the file in a "geo" block (see the documentation).',
                $file . self::APPLIED_SUFFIX
            ));
        }
        if ($applied >= $changed) {
            return CheckResult::pass(
                __('nginx reload'),
                __('nginx loaded the current list at %1 UTC.', gmdate('Y-m-d H:i:s', $applied))
            );
        }
        $pending = time() - $changed;
        return $pending <= $maxDelay
            ? CheckResult::pass(
                __('nginx reload'),
                __('The list changed %1 s ago and nginx has not reloaded it yet.', $pending)
            )
            : CheckResult::fail(__('nginx reload'), __(
                // phpcs:ignore Generic.Files.LineLength.TooLong
                'The list changed %1 s ago and nginx has not reloaded it (the limit is %2 s): check the reload watcher and the nginx error log.',
                $pending,
                $maxDelay
            ));
    }

    /**
     * Rewrites the file under an exclusive lock, atomically (temporary file + rename).
     *
     * This way nginx never reads half a file and two blocks at the same time never lose each other's line.
     *
     * @param string $file
     * @param callable $change fn(string[] $lines): string[] Entry and hand-written lines, header excluded.
     * @return void
     * @throws BlockBackendException
     */
    private function rewrite(string $file, callable $change): void
    {
        $lock = null;
        try {
            $lock = $this->fileDriver->fileOpen($file . '.lock', 'c');
            $this->fileDriver->fileLock($lock, LOCK_EX);
        } catch (FileSystemException $exception) {
            if ($lock !== null) {
                $this->closeLock($lock);
            }
            throw new BlockBackendException(__('Could not lock the nginx blocklist file %1.', $file), $exception);
        }
        try {
            $lines = $this->exists($file) ? $this->readLines($file) : [];
            $lines = array_values(array_filter(
                $lines,
                static fn(string $line): bool => !str_starts_with($line, '# Managed by')
                    && !str_starts_with($line, '# automatically.')
            ));
            $content = self::HEADER . implode("\n", $change($lines)) . "\n";
            $temporary = $this->fileDriver->getParentDirectory($file) . '/.' . $this->fileName($file) . '.'
                . bin2hex(random_bytes(4)) . '.tmp';
            try {
                $this->fileDriver->filePutContents($temporary, $content);
                $this->fileDriver->changePermissions($temporary, 0644);
                $this->fileDriver->rename($temporary, $file);
            } catch (FileSystemException $exception) {
                $this->deleteQuietly($temporary);
                throw new BlockBackendException(
                    __('Could not write the nginx blocklist file %1.', $file),
                    $exception
                );
            }
        } finally {
            $this->closeLock($lock);
        }
    }

    /**
     * Reads the non-empty lines of the blocklist file.
     *
     * @param string $file
     * @return string[] Non-empty lines.
     * @throws BlockBackendException
     */
    private function readLines(string $file): array
    {
        try {
            $content = (string)$this->fileDriver->fileGetContents($file);
        } catch (FileSystemException $exception) {
            throw new BlockBackendException(__('Could not read the nginx blocklist file %1.', $file), $exception);
        }
        return array_values(array_filter(
            array_map('rtrim', explode("\n", $content)),
            static fn(string $line): bool => trim($line) !== ''
        ));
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
     * Parses an address entry line of the blocklist file.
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
     * @return bool
     */
    private function isOwned(string $mark): bool
    {
        return str_starts_with($mark, BlockManager::COMMENT_PREFIX);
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

    /**
     * Tells whether a file exists, treating an unreadable location as missing.
     *
     * @param string $path
     * @return bool
     */
    private function exists(string $path): bool
    {
        try {
            return $this->fileDriver->isFile($path);
        } catch (FileSystemException) {
            return false;
        }
    }

    /**
     * Tells whether PHP can write a file or directory, treating errors as "not writable".
     *
     * @param string $path
     * @return bool
     */
    private function isWritable(string $path): bool
    {
        try {
            return $this->fileDriver->isWritable($path);
        } catch (FileSystemException) {
            return false;
        }
    }

    /**
     * Creates the directory of the blocklist when it is missing.
     *
     * @param string $directory
     * @return bool Whether the directory exists afterwards.
     */
    private function ensureDirectory(string $directory): bool
    {
        try {
            return $this->fileDriver->isDirectory($directory)
                || $this->fileDriver->createDirectory($directory, 0755);
        } catch (FileSystemException) {
            try {
                // Another process may have created it at the same time.
                return $this->fileDriver->isDirectory($directory);
            } catch (FileSystemException) {
                return false;
            }
        }
    }

    /**
     * Reads the modification time of a file.
     *
     * @param string $path
     * @return int Unix time, 0 when the file does not exist or cannot be read.
     */
    private function modifiedAt(string $path): int
    {
        try {
            return $this->fileDriver->isFile($path) ? (int)($this->fileDriver->stat($path)['mtime'] ?? 0) : 0;
        } catch (FileSystemException) {
            return 0;
        }
    }

    /**
     * Deletes a leftover temporary file, ignoring errors: it is only cleanup.
     *
     * @param string $path
     * @return void
     */
    private function deleteQuietly(string $path): void
    {
        try {
            if ($this->fileDriver->isFile($path)) {
                $this->fileDriver->deleteFile($path);
            }
        } catch (FileSystemException) {
            return;
        }
    }

    /**
     * Releases and closes the lock file, ignoring errors: the lock is released anyway when the handle closes.
     *
     * @param resource $lock
     * @return void
     */
    private function closeLock($lock): void
    {
        try {
            $this->fileDriver->fileUnlock($lock);
            $this->fileDriver->fileClose($lock);
        } catch (FileSystemException) {
            return;
        }
    }

    /**
     * Returns the last segment of a path.
     *
     * @param string $path
     * @return string
     */
    private function fileName(string $path): string
    {
        $position = strrpos($path, '/');
        return $position === false ? $path : substr($path, $position + 1);
    }
}

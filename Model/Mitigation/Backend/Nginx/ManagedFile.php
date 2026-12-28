<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation\Backend\Nginx;

use MageLion\AiSentinel\Exception\BlockBackendException;
use MageLion\AiSentinel\Model\Mitigation\Backend\CheckResult;
use Magento\Framework\Exception\FileSystemException;
use Magento\Framework\Filesystem\Driver\File;

/**
 * A file that the module writes and nginx includes (blocklist, allowlist, path rules): atomic rewrites under
 * a lock, and the reload check through "<file>.applied", which the reload watcher touches after nginx loaded
 * the current version of the file.
 */
class ManagedFile
{
    public const APPLIED_SUFFIX = '.applied';

    /**
     * @param File $fileDriver
     */
    public function __construct(private readonly File $fileDriver)
    {
    }

    /**
     * Rewrites the file under an exclusive lock, atomically (temporary file + rename).
     *
     * This way nginx never reads half a file and two writers at the same time never lose each other's line.
     *
     * @param string $file
     * @param string $header Lines written at the top; lines equal to them are not passed to $change.
     * @param callable $change fn(string[] $lines): string[] Current non-empty lines, header excluded.
     * @return void
     * @throws BlockBackendException
     */
    public function rewrite(string $file, string $header, callable $change): void
    {
        $lock = null;
        try {
            $lock = $this->fileDriver->fileOpen($file . '.lock', 'c');
            $this->fileDriver->fileLock($lock, LOCK_EX);
        } catch (FileSystemException $exception) {
            if ($lock !== null) {
                $this->closeLock($lock);
            }
            throw new BlockBackendException(__('Could not lock the nginx file %1.', $file), $exception);
        }
        try {
            $headerLines = array_filter(explode("\n", $header));
            $lines = $this->exists($file) ? $this->readLines($file) : [];
            $lines = array_values(array_filter(
                $lines,
                static fn(string $line): bool => !in_array($line, $headerLines, true)
            ));
            $body = implode("\n", $change($lines));
            $this->write($file, $header . ($body === '' ? '' : $body . "\n"));
        } finally {
            $this->closeLock($lock);
        }
    }

    /**
     * Replaces the whole file under an exclusive lock, atomically.
     *
     * @param string $file
     * @param string $content
     * @return void
     * @throws BlockBackendException
     */
    public function replace(string $file, string $content): void
    {
        $this->rewrite($file, $content, static fn(array $lines): array => []);
    }

    /**
     * Reads the non-empty lines of the file.
     *
     * @param string $file
     * @return string[] Non-empty lines, right-trimmed.
     * @throws BlockBackendException
     */
    public function readLines(string $file): array
    {
        try {
            $content = (string)$this->fileDriver->fileGetContents($file);
        } catch (FileSystemException $exception) {
            throw new BlockBackendException(__('Could not read the nginx file %1.', $file), $exception);
        }
        return array_values(array_filter(
            array_map('rtrim', explode("\n", $content)),
            static fn(string $line): bool => trim($line) !== ''
        ));
    }

    /**
     * Checks that the file (created empty if missing) and its directory can be written.
     *
     * @param string $file
     * @param string $label Label of the check.
     * @param string $header Header of a new file.
     * @return array|null The failed check, or null when it is writable.
     */
    public function checkWritable(string $file, string $label, string $header): ?array
    {
        $directory = $this->fileDriver->getParentDirectory($file);
        if (!$this->ensureDirectory($directory)) {
            return CheckResult::fail(
                $label,
                __('The directory %1 does not exist and could not be created.', $directory)
            );
        }
        if (!$this->exists($file)) {
            try {
                $this->rewrite($file, $header, static fn(array $lines): array => $lines);
            } catch (BlockBackendException $exception) {
                return CheckResult::fail($label, $exception->getMessage());
            }
        }
        if (!$this->isWritable($file) || !$this->isWritable($directory)) {
            return CheckResult::fail($label, __('PHP cannot write %1 (or its directory).', $file));
        }
        return null;
    }

    /**
     * Checks that nginx has loaded the current version of the file.
     *
     * @param string $file
     * @param int $maxDelay Seconds nginx may take to reload a changed file.
     * @param string $scope Scope of the check result.
     * @return array The reload check: nginx confirmed (by touching "<file>.applied") the current file.
     */
    public function checkReload(string $file, int $maxDelay, string $scope = 'common'): array
    {
        $changed = $this->modifiedAt($file);
        $applied = $this->modifiedAt($file . self::APPLIED_SUFFIX);
        $label = __('nginx reload (%1)', $this->fileName($file));
        if ($applied === 0) {
            return CheckResult::fail($label, __(
                // phpcs:ignore Generic.Files.LineLength.TooLong
                'nginx never confirmed loading the file (%1 does not exist): set up the reload watcher and include the file in the nginx configuration (see the documentation).',
                $file . self::APPLIED_SUFFIX
            ), $scope);
        }
        if ($applied >= $changed) {
            return CheckResult::pass(
                $label,
                __('nginx loaded the current file at %1 UTC.', gmdate('Y-m-d H:i:s', $applied)),
                $scope
            );
        }
        $pending = time() - $changed;
        return $pending <= $maxDelay
            ? CheckResult::pass(
                $label,
                __('The file changed %1 s ago and nginx has not reloaded it yet.', $pending),
                $scope
            )
            : CheckResult::fail($label, __(
                // phpcs:ignore Generic.Files.LineLength.TooLong
                'The file changed %1 s ago and nginx has not reloaded it (the limit is %2 s): check the reload watcher and the nginx error log.',
                $pending,
                $maxDelay
            ), $scope);
    }

    /**
     * Tells whether a file exists, treating an unreadable location as missing.
     *
     * @param string $path
     * @return bool
     */
    public function exists(string $path): bool
    {
        try {
            return $this->fileDriver->isFile($path);
        } catch (FileSystemException) {
            return false;
        }
    }

    /**
     * Returns the last segment of a path.
     *
     * @param string $path
     * @return string
     */
    public function fileName(string $path): string
    {
        $position = strrpos($path, '/');
        return $position === false ? $path : substr($path, $position + 1);
    }

    /**
     * Writes the content to a temporary file and renames it over the file.
     *
     * @param string $file
     * @param string $content
     * @return void
     * @throws BlockBackendException
     */
    private function write(string $file, string $content): void
    {
        $temporary = $this->fileDriver->getParentDirectory($file) . '/.' . $this->fileName($file) . '.'
            . bin2hex(random_bytes(4)) . '.tmp';
        try {
            $this->fileDriver->filePutContents($temporary, $content);
            $this->fileDriver->changePermissions($temporary, 0644);
            $this->fileDriver->rename($temporary, $file);
        } catch (FileSystemException $exception) {
            $this->deleteQuietly($temporary);
            throw new BlockBackendException(__('Could not write the nginx file %1.', $file), $exception);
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
     * Creates the directory of the file when it is missing.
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
}

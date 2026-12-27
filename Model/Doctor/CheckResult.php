<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Doctor;

// phpcs:disable Magento2.Functions.StaticFunction -- pure helpers of a value object, never intercepted
/**
 * One line of the doctor report.
 */
class CheckResult
{
    public const OK = 'ok';
    public const INFO = 'info';
    public const WARN = 'warn';
    public const FAIL = 'fail';
    public const UNSUPPORTED = 'unsupported';

    /**
     * @param string $status One of the constants.
     * @param string $label What was checked.
     * @param string $detail What was found.
     * @param string $hint What to do about it (empty when nothing).
     */
    public function __construct(
        public readonly string $status,
        public readonly string $label,
        public readonly string $detail,
        public readonly string $hint = ''
    ) {
    }

    /**
     * Creates a passed check.
     *
     * @param mixed $label
     * @param mixed $detail
     * @param mixed $hint
     * @return self
     */
    public static function ok(mixed $label, mixed $detail, mixed $hint = ''): self
    {
        return new self(self::OK, (string)$label, (string)$detail, (string)$hint);
    }

    /**
     * Creates an informative check.
     *
     * @param mixed $label
     * @param mixed $detail
     * @param mixed $hint
     * @return self
     */
    public static function info(mixed $label, mixed $detail, mixed $hint = ''): self
    {
        return new self(self::INFO, (string)$label, (string)$detail, (string)$hint);
    }

    /**
     * Creates a check with a warning.
     *
     * @param mixed $label
     * @param mixed $detail
     * @param mixed $hint
     * @return self
     */
    public static function warn(mixed $label, mixed $detail, mixed $hint = ''): self
    {
        return new self(self::WARN, (string)$label, (string)$detail, (string)$hint);
    }

    /**
     * Creates a failed check.
     *
     * @param mixed $label
     * @param mixed $detail
     * @param mixed $hint
     * @return self
     */
    public static function fail(mixed $label, mixed $detail, mixed $hint = ''): self
    {
        return new self(self::FAIL, (string)$label, (string)$detail, (string)$hint);
    }

    /**
     * Creates a check that does not apply to this environment.
     *
     * @param mixed $label
     * @param mixed $detail
     * @param mixed $hint
     * @return self
     */
    public static function unsupported(mixed $label, mixed $detail, mixed $hint = ''): self
    {
        return new self(self::UNSUPPORTED, (string)$label, (string)$detail, (string)$hint);
    }

    /**
     * Returns the check as an array for the report.
     *
     * @return array{status: string, label: string, detail: string, hint: string}
     */
    public function toArray(): array
    {
        return ['status' => $this->status, 'label' => $this->label, 'detail' => $this->detail, 'hint' => $this->hint];
    }
}

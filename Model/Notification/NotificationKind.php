<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Notification;

// phpcs:disable Magento2.Functions.StaticFunction -- pure helpers of a value object, never intercepted
/**
 * Why an alert email is sent. Shown as the email's headline.
 */
class NotificationKind
{
    public const OPENED = 'opened';
    public const CLOSED_WITHOUT_OPEN = 'closed_without_open';
    public const ESCALATED = 'escalated';
    public const CLOSED_UNNOTIFIED = 'closed_unnotified';
    public const CLOSED = 'closed';

    /**
     * Returns the translated email headline for a notification kind.
     *
     * @param string $kind
     * @return string Translated headline.
     */
    public static function getHeadline(string $kind): string
    {
        return (string)match ($kind) {
            self::CLOSED_WITHOUT_OPEN => __('Alert received already closed: its opening never arrived'),
            self::ESCALATED => __('Alert updated: higher severity or new subjects'),
            self::CLOSED_UNNOTIFIED => __('Alert closed with subjects that were never notified'),
            self::CLOSED => __('Alert closed'),
            default => __('New alert'),
        };
    }
}

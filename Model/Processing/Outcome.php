<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Processing;

/**
 * What processing one event did to its alert. Stored in the event row; later stages (analysis,
 * notification, actions) decide what to do from it.
 */
class Outcome
{
    /** First notification of the alert, and it is an "open" one. The only outcome that may lead to actions. */
    public const OPENED = 'opened';

    /** Another "open" notification of an alert that is already open (re-notification, priority change...). */
    public const UPDATED = 'updated';

    /** "Closed" notification of an alert that was open. */
    public const CLOSED = 'closed';

    /**
     * "Closed" notification of an alert never seen open (the open one was lost or never sent). Nobody
     * has been told about it yet, so it is notified as if it were an opening, but it never triggers actions.
     */
    public const CLOSED_WITHOUT_OPEN = 'closed_without_open';

    /** "Open" notification arriving after the alert was already closed (out of order). Informational only. */
    public const LATE_OPEN = 'late_open';

    /** Another "closed" notification of an alert that is already closed. */
    public const REPEATED_CLOSE = 'repeated_close';

    /** The payload could not be normalized. */
    public const REJECTED = 'rejected';
}

<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation\Playbook;

use MageLion\AiSentinel\Model\Mitigation\Target;

/**
 * Apache 2.4 (virtual host or .htaccess).
 */
class Apache extends AbstractPlaybook
{
    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return 'apache';
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return 'Apache';
    }

    /**
     * @inheritDoc
     */
    protected function blockIp(Target $target): array
    {
        return [
            'prerequisites' => [
                $this->step(
                    (string)__('Real client IP'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'Behind a CDN, load balancer or proxy, enable mod_remoteip with the proxy addresses; otherwise the rule compares with the proxy address.'
                    ),
                    "RemoteIPHeader X-Forwarded-For\nRemoteIPInternalProxy 10.0.0.0/8"
                ),
            ],
            'steps' => [
                $this->step(
                    (string)__('Deny rule'),
                    (string)__('In the virtual host (then reload Apache) or in the .htaccess of the document root:'),
                    "# " . $target->getComment()
                    . "\n<RequireAll>\n    Require all granted\n    Require not ip " . $target->getCidr()
                    . "\n</RequireAll>"
                ),
            ],
            'undo' => [
                $this->step(
                    (string)__('Unblock'),
                    (string)__('Remove the "Require not ip" line (and reload Apache if it was in the virtual host).')
                ),
            ],
        ];
    }

    /**
     * @inheritDoc
     */
    protected function blockUserAgent(Target $target): array
    {
        return [
            'steps' => [
                $this->step(
                    (string)__('Deny by user agent'),
                    (string)__(
                        'In the virtual host or .htaccess. Check first that no legitimate client shares the user agent.'
                    ),
                    'SetEnvIfNoCase User-Agent "' . $this->userAgentPattern($target)
                    . "\" aisentinel_block\n<RequireAll>\n    Require all granted\n"
                    . "    Require not env aisentinel_block\n</RequireAll>"
                ),
            ],
            'undo' => [$this->step((string)__('Unblock'), (string)__('Remove both directives.'))],
        ];
    }

    /**
     * @inheritDoc
     */
    protected function blockPath(Target $target): array
    {
        return [
            'steps' => [
                $this->step(
                    (string)__('Deny the paths'),
                    (string)__('In the virtual host or .htaccess (mod_alias):'),
                    'RedirectMatch 403 "' . $this->pathPattern($target) . '"'
                ),
            ],
            'undo' => [$this->step((string)__('Unblock'), (string)__('Remove the directive.'))],
        ];
    }

    /**
     * @inheritDoc
     */
    protected function rateLimit(Target $target): array
    {
        return [
            'notes' => [
                (string)__(
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    'Apache has no reliable built-in rate limiting: do it at the CDN or load balancer, or with mod_evasive / mod_qos.'
                ),
            ],
        ];
    }
}

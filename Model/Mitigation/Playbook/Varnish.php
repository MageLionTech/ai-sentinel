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
 * Self-hosted Varnish (the full page cache in front of Magento, without Fastly).
 */
class Varnish extends AbstractPlaybook
{
    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return 'varnish';
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return (string)__('Varnish (self-hosted)');
    }

    /**
     * @inheritDoc
     */
    protected function blockIp(Target $target): array
    {
        $acl = $this->setting('varnish_acl', 'magelion_blocklist');
        return [
            'prerequisites' => [
                $this->step(
                    (string)__('Client IP behind a proxy'),
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    (string)__('If Varnish is behind a TLS terminator or load balancer, client.ip is that proxy: use the PROXY protocol or compare with the address in X-Forwarded-For (vmod std: std.ip()).')
                ),
            ],
            'steps' => [
                $this->step(
                    (string)__('ACL in the VCL'),
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    (string)__('Add the address to the ACL (create it and the check once), then load the new VCL without restarting:'),
                    "acl {$acl} {\n    \"" . $target->getIp() . '"'
                    . ($target->isRange() ? '/' . substr((string)strrchr((string)$target->getCidr(), '/'), 1) : '')
                    . "; # " . $target->getComment()
                    . "\n}\n\nsub vcl_recv {\n    if (client.ip ~ {$acl}) {\n"
                    . "        return (synth(403, \"Forbidden\"));\n    }\n}\n\n# then: sudo varnishreload"
                ),
            ],
            'undo' => [
                $this->step(
                    (string)__('Unblock'),
                    (string)__('Remove the address from the ACL and run varnishreload.')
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
                    (string)__('Condition in vcl_recv'),
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    (string)__('Add it to vcl_recv and run varnishreload. Check first that no legitimate client shares the user agent.'),
                    'if (req.http.User-Agent ~ "' . $this->userAgentPattern($target)
                    . "\") {\n    return (synth(403, \"Forbidden\"));\n}"
                ),
            ],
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
                    (string)__('Condition in vcl_recv'),
                    (string)__('Add it to vcl_recv and run varnishreload.'),
                    'if (req.url ~ "' . $this->pathPattern($target)
                    . "\") {\n    return (synth(403, \"Forbidden\"));\n}"
                ),
            ],
        ];
    }

    /**
     * @inheritDoc
     */
    protected function rateLimit(Target $target): array
    {
        return [
            'notes' => [
                // phpcs:ignore Generic.Files.LineLength.TooLong
                (string)__('Rate limiting in Varnish needs vmod vsthrottle (varnish-modules); otherwise do it in the web server or load balancer.'),
            ],
        ];
    }
}

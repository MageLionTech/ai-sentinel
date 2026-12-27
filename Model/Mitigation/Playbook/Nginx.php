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
 * nginx in front of Magento (self-hosted). Not applicable on Adobe Commerce Cloud, where nginx
 * cannot be changed and Fastly is the edge.
 */
class Nginx extends AbstractPlaybook
{
    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return 'nginx';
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
    protected function blockIp(Target $target): array
    {
        $file = $this->setting('nginx_include_file', '/etc/nginx/conf.d/aisentinel-blocklist.conf');
        return [
            'prerequisites' => [
                $this->step(
                    (string)__('Blocklist file and real client IP'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'The file "%1" must be included in the http or server block of the store. If nginx is behind a CDN, load balancer or proxy, configure the real client IP first (ngx_http_realip_module); otherwise "deny" compares with the proxy address and blocks nothing, or everyone.',
                        $file
                    ),
                    "# http or server block\ninclude {$file};\n\n"
                    . "# behind a proxy / load balancer (use its addresses)\nset_real_ip_from 10.0.0.0/8;\n"
                    . "real_ip_header X-Forwarded-For;\nreal_ip_recursive on;"
                ),
            ],
            'steps' => [
                $this->step(
                    (string)__('Add the address and reload'),
                    (string)__('Append the line to "%1", check the configuration and reload (no downtime):', $file),
                    "echo 'deny " . $target->getCidr() . "; # " . $target->getComment()
                    . "' | sudo tee -a {$file}\nsudo nginx -t && sudo nginx -s reload"
                ),
            ],
            'undo' => [
                $this->step(
                    (string)__('Unblock'),
                    (string)__('Remove the line from "%1", then run nginx -t and reload.', $file)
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
                    (string)__('Condition in the server block'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'Add it to the store server block, then run nginx -t and reload. Check first that no legitimate client shares the user agent.'
                    ),
                    'if ($http_user_agent ~* "' . $this->userAgentPattern($target) . "\") {\n    return 403;\n}"
                ),
            ],
            'undo' => [
                $this->step((string)__('Unblock'), (string)__('Remove the condition, then run nginx -t and reload.')),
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
                    (string)__('Location block'),
                    (string)__(
                        'Add it to the store server block, before the other locations, then run nginx -t and reload.'
                    ),
                    'location ~* "' . $this->pathPattern($target) . "\" {\n    return 403;\n}"
                ),
            ],
            'undo' => [
                $this->step((string)__('Unblock'), (string)__('Remove the location, then run nginx -t and reload.')),
            ],
        ];
    }

    /**
     * @inheritDoc
     */
    protected function rateLimit(Target $target): array
    {
        return [
            'steps' => [
                $this->step(
                    (string)__('Request limiting'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'Define a zone in the http block and apply it to the affected locations (tune rate and burst to the peak of legitimate clients):'
                    ),
                    "limit_req_zone \$binary_remote_addr zone=aisentinel:10m rate=5r/s;\n# in the location\n"
                    . "limit_req zone=aisentinel burst=20 nodelay;\nlimit_req_status 429;"
                ),
            ],
        ];
    }
}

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
 * AWS WAF (v2) in front of CloudFront or a load balancer: addresses in an IP set referenced by a
 * block rule of the web ACL.
 */
class AwsWaf extends AbstractPlaybook
{
    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return 'aws_waf';
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return 'AWS WAF';
    }

    /**
     * @inheritDoc
     */
    protected function blockIp(Target $target): array
    {
        $ipSet = $this->setting('aws_ip_set_name', 'aisentinel-blocklist');
        $scope = $this->setting('aws_scope', 'REGIONAL');
        return [
            'prerequisites' => [
                $this->step(
                    (string)__('IP set and rule'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'The IP set "%1" (scope %2, one per IP version) must exist and a rule of the web ACL must block the requests whose source IP is in it.',
                        $ipSet,
                        $scope
                    )
                ),
            ],
            'steps' => [
                $this->step(
                    (string)__('Add the address'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'Console > WAF & Shield > IP sets > "%1" > Add IP address. Or with the AWS CLI: update-ip-set REPLACES the whole list, so read it first and send every address plus the new one:',
                        $ipSet
                    ),
                    "aws wafv2 get-ip-set --name {$ipSet} --scope {$scope} --id \$IP_SET_ID\n"
                    . "aws wafv2 update-ip-set --name {$ipSet} --scope {$scope} --id \$IP_SET_ID \\\n"
                    . "  --lock-token \$LOCK_TOKEN --addresses <current addresses...> " . $target->getCidr()
                ),
            ],
            'undo' => [
                $this->step(
                    (string)__('Unblock'),
                    (string)__('Remove the address from the IP set (same commands, without it).')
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
                    (string)__('Rule by user agent'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'Web ACL > Add rule > Rule builder: inspect the "User-Agent" header, match type "Matches regular expression" (or "Contains string"), action Block:'
                    ),
                    $this->userAgentPattern($target)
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
                    (string)__('Rule by path'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'Web ACL > Add rule > Rule builder: inspect "URI path", match type "Matches regular expression", action Block:'
                    ),
                    $this->pathPattern($target)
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
            'steps' => [
                $this->step(
                    (string)__('Rate-based rule'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'Web ACL > Add rule > Rate-based rule: limit per source IP over a 1 to 10 minute window, optionally scoped to the affected paths, action Block.'
                    )
                ),
            ],
        ];
    }
}

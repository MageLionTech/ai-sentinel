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
 * Cloudflare: IP Access Rules for addresses, WAF custom rules for user agents and paths.
 */
class Cloudflare extends AbstractPlaybook
{
    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return 'cloudflare';
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return 'Cloudflare';
    }

    /**
     * @inheritDoc
     */
    protected function blockIp(Target $target): array
    {
        $kind = $target->isRange() ? 'ip_range' : ($target->isIpv6() ? 'ip6' : 'ip');
        $value = $target->isRange() ? (string)$target->getCidr() : (string)$target->getIp();
        return [
            'steps' => [
                $this->step(
                    (string)__('IP Access Rule'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'Dashboard > your zone > Security > WAF > Tools > IP Access Rules: add the value below with action "Block" and the note "%1".',
                        $target->getComment()
                    ),
                    $value
                ),
                $this->step(
                    (string)__('Or with the Cloudflare API'),
                    (string)__('With the zone id and an API token with "Zone > Firewall Services > Edit":'),
                    "curl -s -X POST \"https://api.cloudflare.com/client/v4/zones/"
                    . "\$ZONE_ID/firewall/access_rules/rules\" \\\n"
                    . "  -H \"Authorization: Bearer \$CF_TOKEN\" -H 'Content-Type: application/json' \\\n"
                    . "  --data '{\"mode\":\"block\",\"configuration\":"
                    . "{\"target\":\"{$kind}\",\"value\":\"{$value}\"},\"notes\":\""
                    . $target->getComment() . "\"}'"
                ),
            ],
            'undo' => [
                $this->step(
                    (string)__('Unblock'),
                    (string)__('Delete the rule in IP Access Rules (or DELETE .../access_rules/rules/$RULE_ID).')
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
                    (string)__('WAF custom rule'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'Security > WAF > Custom rules: create a rule with this expression (Edit expression) and action "Block". Check first that no legitimate client shares the user agent.'
                    ),
                    '(http.user_agent matches "' . $this->userAgentPattern($target) . '")'
                ),
            ],
            'undo' => [$this->step((string)__('Unblock'), (string)__('Disable or delete the custom rule.'))],
            'notes' => [
                (string)__(
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    'The "matches" operator (regular expressions) needs a Business plan or higher; on other plans use "contains" with a literal fragment.'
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
                    (string)__('WAF custom rule'),
                    (string)__('Security > WAF > Custom rules: create a rule with this expression and action "Block".'),
                    '(http.request.uri.path matches "' . $this->pathPattern($target) . '")'
                ),
            ],
            'undo' => [$this->step((string)__('Unblock'), (string)__('Disable or delete the custom rule.'))],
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
                    (string)__('Rate limiting rule'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'Security > WAF > Rate limiting rules: count requests per IP on the affected paths (or the whole site) and block or challenge above the threshold, for a set time.'
                    )
                ),
            ],
        ];
    }
}

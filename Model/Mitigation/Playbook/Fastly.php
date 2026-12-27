<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation\Playbook;

use MageLion\AiSentinel\Model\Mitigation\BlockRule;
use MageLion\AiSentinel\Model\Mitigation\Target;

/**
 * Fastly, including Adobe Commerce Cloud (managed from Magento with the Fastly_Cdn module).
 * IPs go to a dynamic Edge ACL: entries apply at once, with no new service version, but only block
 * if an active VCL snippet (or the module's "Blocking" feature) uses that ACL.
 */
class Fastly extends AbstractPlaybook
{
    private const ADMIN_PATH = 'Stores > Configuration > Advanced > System > Full Page Cache > Fastly Configuration';

    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return 'fastly';
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return (string)__('Fastly (including Adobe Commerce Cloud)');
    }

    /**
     * @inheritDoc
     */
    protected function blockIp(Target $target): array
    {
        $acl = $this->setting('fastly_blocklist_acl', 'magelion_blocklist');
        $allowlist = $this->setting('fastly_allowlist_acl', 'magelion_allowlist');
        return [
            'prerequisites' => [
                $this->step(
                    (string)__('Edge ACL and blocking snippet'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'The Edge ACL "%1" must exist (%2 > Edge ACL) and an active VCL snippet must block the addresses it contains; adding an address to an ACL that no VCL uses blocks nothing. Snippet of type "recv", created once in %2 > Custom VCL Snippets (it creates and activates a new version: test it on staging first):',
                        $acl,
                        self::ADMIN_PATH
                    ),
                    "if (req.restarts == 0 && fastly.ff.visits_this_service == 0\n"
                    . "    && !(client.ip ~ {$allowlist})\n"
                    . "    && client.ip ~ {$acl}) {\n"
                    . "  error 403 \"Forbidden\";\n}"
                ),
            ],
            'steps' => [
                $this->step(
                    (string)__('Add the address to the ACL'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        '%1 > Edge ACL > "%2": add the entry below (not negated) with the comment "%3" and save. ACL entries apply in a few seconds, without a new version.',
                        self::ADMIN_PATH,
                        $acl,
                        $target->getComment()
                    ),
                    (string)$target->getCidr()
                ),
                $this->step(
                    (string)__('Or with the Fastly API'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'Same change from a terminal, with the service id and a token with write access to the service (requires curl and jq):'
                    ),
                    $this->apiCommands($acl, $target)
                ),
            ],
            'undo' => [
                $this->step(
                    (string)__('Unblock'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'Delete the entry from the Edge ACL "%1" (same screen, or DELETE .../acl/$ACL_ID/entry/$ENTRY_ID).',
                        $acl
                    )
                ),
            ],
            'notes' => [
                (string)__(
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    'Addresses in the allowlist ACL "%1" are never blocked by the snippet above: keep the ERP and office addresses there.',
                    $allowlist
                ),
            ],
        ];
    }

    /**
     * @inheritDoc
     */
    protected function blockUserAgent(Target $target): array
    {
        $keys = [];
        if ($target->getUserAgent() !== null) {
            $token = BlockRule::suggestToken($target->getUserAgent());
            if ($token !== null) {
                $keys[] = BlockRule::USER_AGENT_TOKEN . ':' . $token;
            }
            if (strlen($target->getUserAgent()) <= 250) {
                $keys[] = BlockRule::USER_AGENT . ':' . strtolower($target->getUserAgent());
            }
        }
        return [
            'steps' => array_merge($this->dictionarySteps($keys), [
                $this->step(
                    (string)__('Custom VCL snippet'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        '%1 > Custom VCL Snippets: add a snippet of type "recv" and activate it (new version: test on staging first). Many legitimate clients may share a user agent: check its traffic before blocking it.',
                        self::ADMIN_PATH
                    ),
                    "if (req.http.User-Agent ~ \"" . $this->userAgentPattern($target)
                    . "\") {\n  error 403 \"Forbidden\";\n}"
                ),
            ]),
            'undo' => [
                $this->step(
                    (string)__('Unblock'),
                    (string)__('Delete the dictionary item, or the snippet and activate the new version.')
                ),
            ],
        ];
    }

    /**
     * Builds the step that blocks the rule keys through the Fastly rules dictionary.
     *
     * @param string[] $keys Rule keys for the rules dictionary.
     * @return array[] Steps to block through the dictionary (no new version), when there is a key.
     */
    private function dictionarySteps(array $keys): array
    {
        if ($keys === []) {
            return [];
        }
        $dictionary = $this->config->getFastlyRulesDictionary();
        return [
            $this->step(
                (string)__('Rule in the Edge Dictionary (recommended, no new version)'),
                (string)__(
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    'With one-click blocking enabled, use the "Block" button of this alert. By hand: %1 > Edge Dictionaries > "%2" > add one of these keys (the bot name covers every version and address; the exact value only that one), with a comment as value. It applies in seconds and needs the block rules VCL snippet of the module documentation, created once.',
                    self::ADMIN_PATH,
                    $dictionary
                ),
                implode("\n", $keys)
            ),
        ];
    }

    /**
     * @inheritDoc
     */
    protected function blockPath(Target $target): array
    {
        $keys = array_map(
            static fn(string $path): string => BlockRule::PATH . ':' . $path,
            array_filter(
                $target->getPaths(),
                static fn(string $path): bool => preg_match('#^/[A-Za-z0-9._~/-]{1,200}$#', $path) === 1
            )
        );
        return [
            'steps' => array_merge($this->dictionarySteps(array_values($keys)), [
                $this->step(
                    (string)__('Custom VCL snippet'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        '%1 > Custom VCL Snippets: add the paths to the existing snippet that blocks forbidden URLs, or add a snippet of type "recv" (new version: test on staging first). These paths never exist in the store, so blocking them does not affect customers.',
                        self::ADMIN_PATH
                    ),
                    "if (req.url.path ~ \"" . $this->pathPattern($target) . "\") {\n  error 403 \"Forbidden\";\n}"
                ),
            ]),
            'undo' => [
                $this->step((string)__('Unblock'), (string)__('Remove the condition and activate the new version.')),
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
                    (string)__('Rate limiting'),
                    (string)__(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        '%1 > Rate Limiting protects the paths you list (e.g. search, cart, customer account) per client IP. For whole-site limits Fastly Edge Rate Limiting must be enabled on the service (ask Adobe support on Adobe Commerce Cloud).',
                        self::ADMIN_PATH
                    )
                ),
            ],
        ];
    }

    /**
     * Builds the shell commands that add the target address to the ACL through the Fastly API.
     *
     * @param string $acl
     * @param Target $target
     * @return string
     */
    private function apiCommands(string $acl, Target $target): string
    {
        $subnet = $target->isRange()
            ? ' --data "subnet=' . substr((string)strrchr((string)$target->getCidr(), '/'), 1) . '"'
            : '';
        return "API=https://api.fastly.com/service/\$SERVICE_ID\n"
            . "VERSION=\$(curl -s -H \"Fastly-Key: \$FASTLY_TOKEN\" \$API/details | jq -r '.active_version.number')\n"
            . "ACL_ID=\$(curl -s -H \"Fastly-Key: \$FASTLY_TOKEN\" \$API/version/\$VERSION/acl/{$acl} | jq -r '.id')\n"
            . "curl -s -X POST -H \"Fastly-Key: \$FASTLY_TOKEN\" \$API/acl/\$ACL_ID/entry \\\n"
            . "  --data \"ip=" . $target->getIp() . "\" --data \"negated=0\"{$subnet} --data-urlencode \"comment="
            . $target->getComment() . "\"";
    }
}

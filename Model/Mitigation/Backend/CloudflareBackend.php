<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation\Backend;

use MageLion\AiSentinel\Api\BlockBackendInterface;
use MageLion\AiSentinel\Exception\BlockBackendException;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Cloudflare\CloudflareClient;

/**
 * Cloudflare blocking: IPs go to an account IP list (target "cloudflare_list"), with the module's
 * mark as the item comment, and a custom WAF rule of the zone blocks the list
 * ("ip.src in $<list name>", action block or challenge). Changes are live in seconds. The check
 * fails when no enabled WAF rule of the zone uses the list: items in it would block nothing.
 * Rule blocks (user agent, path...) are not supported: only addresses.
 */
class CloudflareBackend implements BlockBackendInterface
{
    public const CODE = 'cloudflare';
    public const TARGET = 'cloudflare_list';

    private const BLOCKING_ACTIONS = ['block', 'challenge', 'managed_challenge', 'js_challenge'];

    /**
     * @param Config $config
     * @param CloudflareClient $client
     * @param CheckCache $checkCache
     */
    public function __construct(
        private readonly Config $config,
        private readonly CloudflareClient $client,
        private readonly CheckCache $checkCache
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return self::CODE;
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
    public function isConfigured(): bool
    {
        return $this->client->isConfigured();
    }

    /**
     * @inheritDoc
     */
    public function getIpTarget(): string
    {
        return self::TARGET;
    }

    /**
     * @inheritDoc
     */
    public function getRuleTarget(): ?string
    {
        return null;
    }

    /**
     * @inheritDoc
     */
    public function check(bool $useCache = true): array
    {
        if ($useCache && ($cached = $this->getCachedCheck()) !== null) {
            return $cached;
        }
        $result = CheckResult::finish($this->run(), false);
        $this->checkCache->save(self::CODE, $this->settings(), $result);
        return $result;
    }

    /**
     * @inheritDoc
     */
    public function getCachedCheck(): ?array
    {
        return $this->checkCache->load(self::CODE, $this->settings());
    }

    // phpcs:disable Magento2.CodeAnalysis.EmptyBlock -- intentionally empty: nothing to check on this backend
    /**
     * @inheritDoc
     */
    public function assertAddressAllowed(array $target, array $check): void
    {
        // Cloudflare's own allow rules are not read: the module's allowlist and safeguards apply.
    }
    // phpcs:enable Magento2.CodeAnalysis.EmptyBlock

    /**
     * @inheritDoc
     */
    public function getContainer(string $scope, ?array $check): array
    {
        return ['name' => $this->config->getCloudflareListName(), 'id' => $check['list_id'] ?? null];
    }

    /**
     * @inheritDoc
     */
    public function addAddress(string $containerId, array $target, string $mark): string
    {
        // A single address goes without prefix; an IPv6 /64 as a range.
        return $this->client->addItem(
            $containerId,
            $target['subnet'] === null ? (string)$target['ip'] : (string)$target['cidr'],
            $mark
        );
    }

    /**
     * @inheritDoc
     */
    public function addRule(string $containerId, string $key, string $mark): string
    {
        throw new BlockBackendException(__('Cloudflare blocking only supports IP addresses.'));
    }

    /**
     * @inheritDoc
     */
    public function remove(string $target, string $containerId, string $entryId): bool
    {
        return $this->client->deleteItem($containerId, $entryId);
    }

    /**
     * @inheritDoc
     */
    public function listEntries(): array
    {
        if (!$this->client->isConfigured()) {
            return [];
        }
        $list = $this->client->findList($this->config->getCloudflareListName());
        if ($list === null) {
            return [];
        }
        return [[
            'target' => self::TARGET,
            'container_id' => (string)$list['id'],
            'entries' => array_map(
                static fn(array $item): array => [
                    'id' => (string)($item['id'] ?? ''),
                    'mark' => (string)($item['comment'] ?? ''),
                ],
                $this->client->listItems((string)$list['id'])
            ),
        ]];
    }

    /**
     * Runs the Cloudflare checks: credentials, IP list and WAF rule.
     *
     * @return array
     */
    private function run(): array
    {
        $result = CheckResult::start(['list_id' => null]);
        if (!$this->client->isConfigured()) {
            $result['checks'][] = CheckResult::fail(
                __('Credentials'),
                __('No Cloudflare account id or API token is configured.')
            );
            return $result;
        }
        $name = $this->config->getCloudflareListName();
        try {
            $list = $this->client->findList($name);
            if ($list === null || ($list['kind'] ?? '') !== 'ip') {
                $result['checks'][] = CheckResult::fail(
                    __('IP list'),
                    __(
                        // phpcs:ignore Generic.Files.LineLength.TooLong
                        'The account has no IP list named "%1": create it (Manage Account > Configurations > Lists).',
                        $name
                    )
                );
                return $result;
            }
            $result['list_id'] = (string)$list['id'];
            $result['checks'][] = CheckResult::pass(
                __('IP list'),
                __('The IP list "%1" exists (%2 item(s)).', $name, (int)($list['num_items'] ?? 0))
            );
            $result['checks'][] = $this->checkWafRule($name);
        } catch (BlockBackendException $exception) {
            $result['checks'][] = CheckResult::fail(__('Cloudflare API'), $exception->getMessage());
        }
        return $result;
    }

    /**
     * Checks that an enabled custom WAF rule of the zone blocks the list.
     *
     * @param string $listName
     * @return array
     * @throws BlockBackendException
     */
    private function checkWafRule(string $listName): array
    {
        $zoneId = $this->config->getCloudflareZoneId();
        if ($zoneId === '') {
            return CheckResult::fail(
                __('WAF rule'),
                __('No zone id is configured: it is needed to check that a WAF rule blocks the list.')
            );
        }
        foreach ($this->client->getCustomFirewallRules($zoneId) as $rule) {
            if (($rule['enabled'] ?? true) !== false
                && in_array($rule['action'] ?? '', self::BLOCKING_ACTIONS, true)
                && preg_match('/\$' . preg_quote($listName, '/') . '\b/', (string)($rule['expression'] ?? ''))
            ) {
                return CheckResult::pass(
                    __('WAF rule'),
                    __(
                        'The custom WAF rule "%1" (%2) uses the list.',
                        (string)($rule['description'] ?? $rule['id'] ?? '-'),
                        (string)$rule['action']
                    )
                );
            }
        }
        return CheckResult::fail(__('WAF rule'), __(
            // phpcs:ignore Generic.Files.LineLength.TooLong
            'No enabled custom WAF rule of the zone blocks the list: add one with the expression "ip.src in $%1" and the action Block.',
            $listName
        ));
    }

    /**
     * Returns the settings the cached check depends on.
     *
     * @return array
     */
    private function settings(): array
    {
        return [
            $this->config->getCloudflareAccountId(),
            $this->config->getCloudflareZoneId(),
            $this->config->getCloudflareListName(),
            $this->config->getCloudflareApiBaseUrl(),
        ];
    }
}

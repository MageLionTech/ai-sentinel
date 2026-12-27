<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Fastly;

use MageLion\AiSentinel\Exception\FastlyException;
use MageLion\AiSentinel\Helper\Config;
use Magento\Framework\App\CacheInterface;
use Magento\Framework\Serialize\Serializer\Json;

/**
 * Checks that a block written to Fastly will actually block, before offering or doing it:
 * credentials, active version, the blocklist ACL (IPs) and the rules dictionary (user agents,
 * fingerprints, paths) exist, and the active VCL uses them: an entry that no VCL reads blocks
 * nothing. IP blocks and rule blocks are ready independently ("ok" / "rules_ok"), so a project can
 * use one without the other. The result is cached for a while so the admin pages
 * never wait for the Fastly API; blocking itself always re-checks.
 */
class Preflight
{
    private const CACHE_KEY_PREFIX = 'magelion_aisentinel_fastly_preflight_';
    private const CACHE_TAG = 'MAGELION_AISENTINEL';
    private const CACHE_LIFETIME = 900;

    /**
     * @param Config $config
     * @param FastlyClient $client
     * @param CacheInterface $cache
     * @param Json $json
     */
    public function __construct(
        private readonly Config $config,
        private readonly FastlyClient $client,
        private readonly CacheInterface $cache,
        private readonly Json $json
    ) {
    }

    /**
     * Checks that Fastly blocks would apply, using the cached result when allowed.
     *
     * @param bool $useCache
     * @return array{ok: bool, rules_ok: bool, checked_at: string, version: int|null, acl_id: string|null,
     *     allowlist_acl_id: string|null, dictionary_id: string|null, checks: array[]} Each check: {label,
     *     ok, detail, scope} with scope "common", "ip" or "rules".
     */
    public function check(bool $useCache = true): array
    {
        if ($useCache && ($cached = $this->getCached()) !== null) {
            return $cached;
        }
        $result = $this->run();
        $this->cache->save(
            $this->json->serialize($result),
            $this->cacheKey(),
            [self::CACHE_TAG],
            self::CACHE_LIFETIME
        );
        return $result;
    }

    /**
     * Returns the cached result of the last check.
     *
     * @return array|null Last result, if still cached (never calls Fastly).
     */
    public function getCached(): ?array
    {
        $cached = $this->cache->load($this->cacheKey());
        if (!$cached) {
            return null;
        }
        $decoded = $this->json->unserialize($cached);
        return is_array($decoded) ? $decoded : null;
    }

    /**
     * Runs every check against the Fastly API.
     *
     * @return array
     */
    private function run(): array
    {
        $result = [
            'ok' => false,
            'rules_ok' => false,
            'checked_at' => gmdate('Y-m-d H:i:s'),
            'version' => null,
            'acl_id' => null,
            'allowlist_acl_id' => null,
            'dictionary_id' => null,
            'checks' => [],
        ];
        if (!$this->client->isConfigured()) {
            $result['checks'][] = $this->fail(
                __('Credentials'),
                __('No Fastly service id or API token is configured.')
            );
            return $result;
        }
        try {
            $result['version'] = $this->client->getActiveVersion();
            $result['checks'][] = $this->pass(__('Service'), __('Active version %1.', $result['version']));
            $vcl = $this->client->getGeneratedVcl($result['version']);
            $result = $this->checkRules($this->checkAcls($result, $vcl), $vcl);
        } catch (FastlyException $exception) {
            $result['checks'][] = $this->fail(__('Fastly API'), $exception->getMessage());
            return $result;
        }
        $result['ok'] = $this->allPass($result['checks'], ['common', 'ip']);
        $result['rules_ok'] = $this->allPass($result['checks'], ['common', 'rules']);
        return $result;
    }

    /**
     * Checks the rules dictionary and that the active VCL reads it.
     *
     * @param array $result
     * @param string $vcl Generated VCL of the active version.
     * @return array
     * @throws FastlyException
     */
    private function checkRules(array $result, string $vcl): array
    {
        $dictionary = $this->config->getFastlyRulesDictionary();
        $result['dictionary_id'] = $this->client->findDictionaryId($result['version'], $dictionary);
        if ($result['dictionary_id'] === null) {
            $result['checks'][] = $this->fail(
                __('Rules dictionary'),
                __(
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    'The Edge Dictionary "%1" does not exist: user agent, fingerprint and path blocks are not available.',
                    $dictionary
                ),
                'rules'
            );
            return $result;
        }
        $result['checks'][] = $this->pass(
            __('Rules dictionary'),
            __('The Edge Dictionary "%1" exists.', $dictionary),
            'rules'
        );
        $used = preg_match('/table\.(contains|lookup)\(\s*' . preg_quote($dictionary, '/') . '\b/', $vcl) === 1;
        $result['checks'][] = $used
            ? $this->pass(__('Rules VCL'), __('The active VCL reads the dictionary "%1".', $dictionary), 'rules')
            : $this->fail(
                __('Rules VCL'),
                __(
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    'No active VCL reads the dictionary "%1": rules added to it would block nothing. Add the block rules VCL snippet first (see the module documentation).',
                    $dictionary
                ),
                'rules'
            );
        return $result;
    }

    /**
     * Tells whether every check of the given scopes passed.
     *
     * @param array[] $checks
     * @param string[] $scopes
     * @return bool
     */
    private function allPass(array $checks, array $scopes): bool
    {
        foreach ($checks as $check) {
            if (in_array($check['scope'], $scopes, true) && !$check['ok']) {
                return false;
            }
        }
        return true;
    }

    /**
     * Checks the blocklist and allowlist ACLs and that the active VCL uses the blocklist.
     *
     * @param array $result
     * @param string $vcl Generated VCL of the active version.
     * @return array
     * @throws FastlyException
     */
    private function checkAcls(array $result, string $vcl): array
    {
        $acl = $this->config->getFastlyBlocklistAcl();
        $result['acl_id'] = $this->client->findAclId($result['version'], $acl);
        if ($result['acl_id'] === null) {
            $result['checks'][] = $this->fail(
                __('Blocklist ACL'),
                __('The Edge ACL "%1" does not exist in the active version.', $acl),
                'ip'
            );
            return $result;
        }
        $result['checks'][] = $this->pass(__('Blocklist ACL'), __('The Edge ACL "%1" exists.', $acl), 'ip');

        $allowlist = $this->config->getFastlyAllowlistAcl();
        if ($allowlist !== '') {
            $result['allowlist_acl_id'] = $this->client->findAclId($result['version'], $allowlist);
            $result['checks'][] = $result['allowlist_acl_id'] === null
                ? $this->fail(
                    __('Allowlist ACL'),
                    __(
                        'The Edge ACL "%1" does not exist: nothing would protect the allowlisted addresses.',
                        $allowlist
                    )
                )
                : $this->pass(__('Allowlist ACL'), __('The Edge ACL "%1" exists.', $allowlist));
        }

        $used = preg_match('/~\s*' . preg_quote($acl, '/') . '\b/', $vcl) === 1;
        $result['checks'][] = $used
            ? $this->pass(__('Blocking VCL'), __('The active VCL checks addresses against "%1".', $acl), 'ip')
            : $this->fail(
                __('Blocking VCL'),
                __(
                    // phpcs:ignore Generic.Files.LineLength.TooLong
                    'No active VCL uses the ACL "%1": entries added to it would block nothing. Add the blocking snippet first.',
                    $acl
                ),
                'ip'
            );
        return $result;
    }

    /**
     * Builds a passed check.
     *
     * @param mixed $label
     * @param mixed $detail
     * @param string $scope
     * @return array
     */
    private function pass(mixed $label, mixed $detail, string $scope = 'common'): array
    {
        return ['label' => (string)$label, 'ok' => true, 'detail' => (string)$detail, 'scope' => $scope];
    }

    /**
     * Builds a failed check.
     *
     * @param mixed $label
     * @param mixed $detail
     * @param string $scope
     * @return array
     */
    private function fail(mixed $label, mixed $detail, string $scope = 'common'): array
    {
        return ['label' => (string)$label, 'ok' => false, 'detail' => (string)$detail, 'scope' => $scope];
    }

    /**
     * Returns the cache key of the check result.
     *
     * @return string Per service and ACL, so a config change never reuses a stale result.
     */
    private function cacheKey(): string
    {
        return self::CACHE_KEY_PREFIX . hash('sha256', implode('|', [
            $this->config->getFastlyServiceId(),
            $this->config->getFastlyBlocklistAcl(),
            $this->config->getFastlyAllowlistAcl(),
            $this->config->getFastlyRulesDictionary(),
            $this->config->getFastlyApiBaseUrl(),
        ]));
    }
}

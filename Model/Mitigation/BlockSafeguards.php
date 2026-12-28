<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation;

use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Network\CidrMatcher;
use MageLion\AiSentinel\Model\Storage\AllowlistStorage;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Exception\LocalizedException;

/**
 * Checks every block goes through, whoever asks for it (admin, CLI, later the automatic blocking):
 *  - only single addresses (IPv4 /32, IPv6 /128) or an IPv6 /64, never wider ranges;
 *  - never private, loopback or otherwise internal addresses (they would be the proxy or the ERP);
 *  - never an address of the module's own allowlist;
 *  - addresses with recent orders are flagged (a human may still confirm);
 *  - rules (user agents, fingerprints, paths) that would block every browser or a vital part of the
 *    store are refused, and those that may hit legitimate clients (search engines, link previews,
 *    TLS fingerprints, browser user agents) need a confirmation.
 */
class BlockSafeguards
{
    /**
     * Ranges that must never be blocked: private, loopback, link-local, CGNAT, unspecified.
     */
    private const INTERNAL_RANGES = [
        '0.0.0.0/8',
        '10.0.0.0/8',
        '100.64.0.0/10',
        '127.0.0.0/8',
        '169.254.0.0/16',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '224.0.0.0/4',
        '240.0.0.0/4',
        '::/128',
        '::1/128',
        '64:ff9b::/96',
        '2002::/16',
        'fc00::/7',
        'fe80::/10',
        'ff00::/8',
    ];

    /**
     * Search engines and link-preview bots: blocking them hurts SEO or shared links.
     */
    private const CONFIRM_TOKENS = [
        'googlebot', 'adsbot-google', 'mediapartners-google', 'googleother', 'google-inspectiontool',
        'bingbot', 'adidxbot', 'applebot', 'duckduckbot', 'yandexbot', 'yandex', 'baiduspider',
        'facebookexternalhit', 'facebookcatalog', 'twitterbot', 'linkedinbot', 'slackbot', 'whatsapp',
        'pinterestbot', 'telegrambot', 'discordbot',
    ];

    /**
     * First path segments of the store that must never be blocked as a whole.
     */
    private const VITAL_PATH_PREFIXES = [
        '/checkout', '/customer', '/rest', '/graphql', '/soap', '/oauth', '/static', '/media', '/pub/static',
        '/pub/media', '/catalogsearch', '/sales', '/wishlist', '/paypal', '/downloadable', '/admin',
        '/index.php', '/health_check.php', '/robots.txt', '/sitemap',
    ];

    private const MAX_KEY_LENGTH = 256;

    /**
     * @param Config $config
     * @param CidrMatcher $cidrMatcher
     * @param ResourceConnection $resourceConnection
     * @param AllowlistStorage $allowlistStorage
     */
    public function __construct(
        private readonly Config $config,
        private readonly CidrMatcher $cidrMatcher,
        private readonly ResourceConnection $resourceConnection,
        private readonly AllowlistStorage $allowlistStorage
    ) {
    }

    /**
     * Returns the addresses that are never blocked: the managed allowlist plus the legacy setting.
     *
     * @return string[]
     */
    public function getAllowlist(): array
    {
        return array_values(array_unique(array_merge(
            $this->allowlistStorage->getCurrentCidrs(),
            $this->config->getBlockAllowlist()
        )));
    }

    /**
     * Validates an IP or CIDR as a block target and returns its canonical parts.
     *
     * @param string $address IP or CIDR.
     * @return array{cidr: string, ip: string, subnet: int|null, ipv6: bool} "subnet" is null for a
     *     single address.
     * @throws LocalizedException When the value is not allowed as a block target.
     */
    public function normalize(string $address): array
    {
        $cidr = $this->cidrMatcher->normalizeCidr(trim($address));
        if ($cidr === null) {
            throw new LocalizedException(__('"%1" is not a valid IP address.', $address));
        }
        [$ip, $prefix] = explode('/', $cidr) + [1 => ''];
        $ipv6 = str_contains($ip, ':');
        $prefix = $prefix === '' ? ($ipv6 ? 128 : 32) : (int)$prefix;
        if ((!$ipv6 && $prefix !== 32) || ($ipv6 && !in_array($prefix, [64, 128], true))) {
            throw new LocalizedException(__(
                'Only single addresses (or an IPv6 /64) can be blocked, not "%1".',
                $address
            ));
        }
        $single = ($ipv6 && $prefix === 128) || (!$ipv6 && $prefix === 32);
        if (!$single) {
            // Store the network address of the /64, whatever host part was given.
            $ip = (string)inet_ntop(substr((string)inet_pton($ip), 0, 8) . str_repeat("\0", 8));
        }
        return [
            'cidr' => $ip . '/' . $prefix,
            'ip' => $ip,
            'subnet' => $single ? null : $prefix,
            'ipv6' => $ipv6,
        ];
    }

    /**
     * Refuses internal addresses and addresses in the allowlist.
     *
     * @param string $ip
     * @return void
     * @throws LocalizedException When the address must never be blocked.
     */
    public function assertBlockable(string $ip): void
    {
        if ($this->cidrMatcher->matchesAny($ip, self::INTERNAL_RANGES)) {
            throw new LocalizedException(__('%1 is a private or internal address: it is never blocked.', $ip));
        }
        if ($this->cidrMatcher->matchesAny($ip, $this->getAllowlist())) {
            throw new LocalizedException(__('%1 is in the AI Sentinel allowlist: it is never blocked.', $ip));
        }
    }

    /**
     * A range is checked as a whole: it must not contain any internal or allowlisted address.
     *
     * @param string $cidr Canonical CIDR as returned by normalize().
     * @return void
     * @throws LocalizedException When the range must never be blocked.
     */
    public function assertRangeBlockable(string $cidr): void
    {
        if ($this->cidrMatcher->overlapsAny($cidr, self::INTERNAL_RANGES)) {
            throw new LocalizedException(__('%1 contains private or internal addresses: it is never blocked.', $cidr));
        }
        if ($this->cidrMatcher->overlapsAny($cidr, $this->getAllowlist())) {
            throw new LocalizedException(__(
                '%1 contains an address of the AI Sentinel allowlist: it is never blocked.',
                $cidr
            ));
        }
    }

    /**
     * Validates a block rule and builds its dictionary key.
     *
     * @param string $kind One of the BlockRule constants.
     * @param string $value As given (user agent, token, fingerprint or path).
     * @return array{kind: string, key: string, value: string} Normalized rule and dictionary key.
     * @throws LocalizedException When the rule is malformed or must never be applied.
     */
    public function normalizeRule(string $kind, string $value): array
    {
        $value = $this->normalizeRuleValue($kind, $value);
        $key = $kind . ':' . $value;
        if (strlen($key) > self::MAX_KEY_LENGTH) {
            throw new LocalizedException(__(
                'The value is too long for a Fastly dictionary key: block the bot name instead of the whole user agent.'
            ));
        }
        return ['kind' => $kind, 'key' => $key, 'value' => $value];
    }

    /**
     * Returns the warning a human must confirm before applying a rule, if any.
     *
     * @param array $rule As returned by normalizeRule().
     * @return string|null Why a human must confirm this rule, if so.
     */
    public function getRuleWarning(array $rule): ?string
    {
        if ($rule['kind'] === BlockRule::USER_AGENT_TOKEN && in_array($rule['value'], self::CONFIRM_TOKENS, true)) {
            return (string)__(
                '"%1" is a search engine or link-preview bot: blocking it can hurt SEO or shared links.',
                $rule['value']
            );
        }
        if ($rule['kind'] === BlockRule::USER_AGENT_TOKEN && $this->looksLikeLibrary($rule['value'])) {
            return (string)__(
                '"%1" is an HTTP library or SDK name: integrations and monitoring tools of the store may use it.',
                $rule['value']
            );
        }
        if ($rule['kind'] === BlockRule::USER_AGENT && $rule['value'] === '') {
            return (string)__(
                // phpcs:ignore Generic.Files.LineLength.TooLong
                'This blocks every request without a user agent: health checks and server-to-server integrations often send none.'
            );
        }
        if ($rule['kind'] === BlockRule::USER_AGENT && $this->looksLikeBrowser($rule['value'])) {
            return (string)__('This is a regular browser user agent: thousands of legitimate customers may share it.');
        }
        if (in_array($rule['kind'], [BlockRule::JA3, BlockRule::JA4], true)) {
            return (string)__(
                // phpcs:ignore Generic.Files.LineLength.TooLong
                'TLS fingerprints are shared by every client using the same software (browsers, apps, libraries): check first that legitimate customers do not use it.'
            );
        }
        return null;
    }

    /**
     * Normalizes and validates a rule value according to its kind.
     *
     * @param string $kind
     * @param string $value
     * @return string
     * @throws LocalizedException
     */
    private function normalizeRuleValue(string $kind, string $value): string
    {
        $lower = strtolower(trim($value));
        return match ($kind) {
            BlockRule::USER_AGENT_TOKEN => $this->normalizeToken($value),
            BlockRule::USER_AGENT => $lower,
            BlockRule::JA3 => $this->normalizePattern($lower, '/^[0-9a-f]{32}$/', $kind),
            BlockRule::JA4 => $this->normalizePattern($lower, '/^[a-z0-9_]{10,64}$/', $kind),
            BlockRule::PATH => $this->normalizePath($value),
            default => throw new LocalizedException(__('Unknown rule type "%1".', $kind)),
        };
    }

    /**
     * Checks whether a user agent claims to be a search engine or link-preview bot.
     *
     * @param string|null $userAgent
     * @return bool Whether the traffic claims to be a search engine or link-preview bot.
     */
    public function isProtectedBot(?string $userAgent): bool
    {
        return $userAgent !== null && array_intersect(BlockRule::tokensOf($userAgent), self::CONFIRM_TOKENS) !== [];
    }

    /**
     * Validates a bot name, refusing tokens present in every browser.
     *
     * @param string $value
     * @return string
     * @throws LocalizedException
     */
    private function normalizeToken(string $value): string
    {
        $token = strtolower(trim($value));
        if (!preg_match(BlockRule::TOKEN_PATTERN, $token)) {
            throw new LocalizedException(__(
                '"%1" is not a valid bot name (letters, digits, ".", "_" or "-", 3 to 64 characters).',
                $value
            ));
        }
        if (in_array($token, BlockRule::NEVER_BLOCK_TOKENS, true)) {
            throw new LocalizedException(__(
                '"%1" appears in every browser user agent: blocking it would block everyone.',
                $token
            ));
        }
        return $token;
    }

    /**
     * Lowercases a fingerprint value and checks it against its pattern.
     *
     * @param string $value
     * @param string $pattern
     * @param string $kind
     * @return string
     * @throws LocalizedException
     */
    private function normalizePattern(string $value, string $pattern, string $kind): string
    {
        if (!preg_match($pattern, $value)) {
            throw new LocalizedException(__('"%1" is not a valid %2 value.', $value, $kind));
        }
        return $value;
    }

    /**
     * Validates a path rule, refusing paths vital to the store.
     *
     * @param string $value
     * @return string
     * @throws LocalizedException
     */
    private function normalizePath(string $value): string
    {
        $path = (string)strtok(trim($value), '?');
        if ($path === '/') {
            throw new LocalizedException(__('"%1" is a vital part of the store: it is never blocked.', $path));
        }
        if (!preg_match('#^/[A-Za-z0-9._~/-]{1,200}$#', $path)) {
            throw new LocalizedException(__(
                '"%1" is not a valid path (it must start with "/" and contain only letters, digits and . _ ~ / -).',
                $value
            ));
        }
        // Magento routing is case-insensitive: so is this check.
        $lower = strtolower($path);
        foreach (self::VITAL_PATH_PREFIXES as $prefix) {
            if ($lower === $prefix || str_starts_with($lower, $prefix . '/') || $lower === rtrim($prefix, '/') . '/') {
                throw new LocalizedException(__('"%1" is a vital part of the store: it is never blocked.', $path));
            }
        }
        return $path;
    }

    /**
     * Checks whether a bot name matches the library user agent patterns.
     *
     * @param string $token Lowercase bot name.
     * @return bool Whether it is the name of an HTTP library or SDK (the "library user agent" rule patterns).
     */
    public function looksLikeLibrary(string $token): bool
    {
        foreach ($this->config->getRulePatterns('library_user_agent') as $pattern) {
            if (preg_match($pattern, $token) === 1 || preg_match($pattern, $token . '/1.0') === 1) {
                return true;
            }
        }
        return false;
    }

    /**
     * Checks whether a user agent is a regular browser one.
     *
     * @param string $userAgent Lowercase.
     * @return bool
     */
    private function looksLikeBrowser(string $userAgent): bool
    {
        // Any "Mozilla/..." user agent that does not name a bot (Chrome, Firefox, Safari, but also IE,
        // legacy Opera and in-app web views) is a browser.
        return str_starts_with($userAgent, 'mozilla/')
            && preg_match('#(bot|crawl|spider|slurp|agent|fetch|preview)#', $userAgent) !== 1;
    }

    /**
     * Counts the recent orders placed from an IP.
     *
     * @param string $ip
     * @return int Orders placed from the address in the configured period (0 when the check is off).
     */
    public function countRecentOrders(string $ip): int
    {
        $days = $this->config->getRecentOrdersDays();
        if ($days === 0) {
            return 0;
        }
        $connection = $this->resourceConnection->getConnection();
        // created_at is indexed and narrows the rows first; remote_ip is not indexed.
        return (int)$connection->fetchOne(
            $connection->select()
                ->from($this->resourceConnection->getTableName('sales_order'), ['COUNT(*)'])
                ->where('created_at >= ?', gmdate('Y-m-d H:i:s', time() - $days * 86400))
                ->where('remote_ip = ?', $ip)
        );
    }
}

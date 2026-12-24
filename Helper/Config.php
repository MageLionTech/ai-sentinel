<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Helper;

use MageLion\AiSentinel\Model\Analysis\Severity;
use MageLion\AiSentinel\Model\Config\Source\IpDisclosure;
use MageLion\AiSentinel\Model\Config\Source\LlmProvider;
use MageLion\AiSentinel\Model\Config\Source\NotificationAction;
use MageLion\AiSentinel\Model\Config\Source\StructuredOutputMode;
use MageLion\AiSentinel\Model\Network\CidrMatcher;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Encryption\EncryptorInterface;

/**
 * Reads the module's system.xml configuration. Every value is global (default scope): the module
 * protects the whole installation, not one website.
 *
 * Settings of an inbound source live under "magelion_aisentinel/source_<code>/*", so a new source
 * only has to add its own system.xml group with the same field ids to be configurable.
 */
class Config
{
    private const XML_PATH_ENABLED = 'magelion_aisentinel/general/enabled';
    private const XML_PATH_MAX_EVENTS_PER_MINUTE = 'magelion_aisentinel/general/max_events_per_minute';
    private const XML_PATH_PROCESS_IMMEDIATELY = 'magelion_aisentinel/general/process_immediately';
    private const XML_PATH_CLIENT_IP_HEADER = 'magelion_aisentinel/general/client_ip_header';
    private const XML_PATH_MAX_IMMEDIATE = 'magelion_aisentinel/general/max_immediate_processing';
    private const XML_PATH_SOURCE_PREFIX = 'magelion_aisentinel/source_';
    private const XML_PATH_EVENT_RETENTION_DAYS = 'magelion_aisentinel/retention/event_days';
    private const XML_PATH_ALERT_RETENTION_DAYS = 'magelion_aisentinel/retention/alert_days';
    private const XML_PATH_AUDIT_RETENTION_DAYS = 'magelion_aisentinel/retention/audit_days';

    private const XML_PATH_PRIORITY_LEVEL_PREFIX = 'magelion_aisentinel/analysis/level_priority_';
    private const XML_PATH_CONDITION_LEVELS = 'magelion_aisentinel/analysis/condition_levels';
    private const XML_PATH_UNATTRIBUTED_MAX_LEVEL = 'magelion_aisentinel/analysis/unattributed_max_level';
    private const XML_PATH_RULE_PREFIX = 'magelion_aisentinel/analysis/rule_';
    private const XML_PATH_ERROR_RATIO_MIN_REQUESTS = 'magelion_aisentinel/analysis/rule_error_ratio_min_requests';
    private const XML_PATH_ERROR_RATIO_MIN_PERCENT = 'magelion_aisentinel/analysis/rule_error_ratio_min_percent';

    private const XML_PATH_NOTIFICATION_ENABLED = 'magelion_aisentinel/notification/enabled';
    private const XML_PATH_NOTIFICATION_RECIPIENTS = 'magelion_aisentinel/notification/recipients';
    private const XML_PATH_NOTIFICATION_SENDER = 'magelion_aisentinel/notification/sender_identity';
    private const XML_PATH_NOTIFICATION_ACTION_PREFIX = 'magelion_aisentinel/notification/action_';
    private const XML_PATH_NOTIFICATION_CLOSED = 'magelion_aisentinel/notification/notify_closed';
    private const XML_PATH_NOTIFICATION_MAX_PER_HOUR = 'magelion_aisentinel/notification/max_emails_per_hour';
    private const XML_PATH_ALERT_TEMPLATE = 'magelion_aisentinel/notification/alert_template';
    private const XML_PATH_DIGEST_TEMPLATE = 'magelion_aisentinel/notification/digest_template';

    private const XML_PATH_AI_PREFIX = 'magelion_aisentinel/ai/';
    private const XML_PATH_LOCALE = 'general/locale/code';
    private const XML_PATH_MITIGATION_PREFIX = 'magelion_aisentinel/mitigation/';
    private const XML_PATH_BLOCK_PREFIX = 'magelion_aisentinel/fastly_block/';
    private const XML_PATH_AUTOBLOCK_PREFIX = 'magelion_aisentinel/autoblock/';
    private const XML_PATH_NERDGRAPH_PREFIX = 'magelion_aisentinel/newrelic_verify/';
    private const NERDGRAPH_ENDPOINTS = [
        'us' => 'https://api.newrelic.com/graphql',
        'eu' => 'https://api.eu.newrelic.com/graphql',
    ];
    // phpcs:ignore Magento2.SQL.RawQuery -- NRQL for New Relic, not SQL
    private const DEFAULT_NERDGRAPH_NRQL = 'SELECT count(*) FROM Log WHERE client_ip = {ip} SINCE 30 minutes ago';
    private const AUTOBLOCK_MODE_LIVE = 'live';

    /**
     * Where Fastly_Cdn keeps its credentials (read by path: no dependency on that module).
     */
    private const XML_PATH_FASTLY_CDN_SERVICE_ID = 'system/full_page_cache/fastly/fastly_service_id';
    private const XML_PATH_FASTLY_CDN_API_KEY = 'system/full_page_cache/fastly/fastly_api_key';
    private const CREDENTIALS_OWN = 'own';
    private const DEFAULT_FASTLY_API = 'https://api.fastly.com';

    /**
     * Source priority => config field suffix. Anything else (or no priority) uses "unknown".
     */
    private const PRIORITY_FIELDS = ['CRITICAL' => 'critical', 'HIGH' => 'high', 'MEDIUM' => 'medium', 'LOW' => 'low'];
    private const PRIORITY_FIELD_UNKNOWN = 'unknown';

    private const SOURCE_FIELD_ENABLED = 'enabled';
    private const SOURCE_FIELD_AUTH_HEADER = 'auth_header';
    private const SOURCE_FIELD_AUTH_SECRET = 'auth_secret';
    private const SOURCE_FIELD_ALLOWED_IPS = 'allowed_ips';
    private const SOURCE_FIELD_MAX_PAYLOAD_KB = 'max_payload_kb';

    private const DEFAULT_MAX_PAYLOAD_KB = 256;
    private const MAX_PAYLOAD_KB = 4096;
    /**
     * Worst-case probe every rule pattern must survive when saved: as long as the longest value the
     * rules ever match (Sanitizer caps strings at 1024), in the shapes that make nested quantifiers explode.
     */
    private const PATTERN_PROBES = ['a', '/', 'a/', '.php?', 'a.'];

    /**
     * @var array<string, string[]> Compiled rule patterns by rule code.
     */
    private array $rulePatterns = [];

    /**
     * @param ScopeConfigInterface $scopeConfig
     * @param EncryptorInterface $encryptor
     * @param CidrMatcher $cidrMatcher
     */
    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly EncryptorInterface $encryptor,
        private readonly CidrMatcher $cidrMatcher
    ) {
    }

    /**
     * @return bool
     */
    public function isEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_ENABLED);
    }

    /**
     * @return bool Whether the webhook processes each event right after answering.
     */
    public function isImmediateProcessingEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_PROCESS_IMMEDIATELY);
    }

    /**
     * @return int 0 means no limit.
     */
    public function getMaxEventsPerMinute(): int
    {
        return max(0, (int)$this->scopeConfig->getValue(self::XML_PATH_MAX_EVENTS_PER_MINUTE));
    }

    /**
     * @return string Header that carries the real client address behind the CDN ("" = connection address).
     */
    public function getClientIpHeader(): string
    {
        $header = trim((string)$this->scopeConfig->getValue(self::XML_PATH_CLIENT_IP_HEADER));
        return preg_match('/^[A-Za-z0-9-]{1,64}$/', $header) === 1 ? $header : '';
    }

    /**
     * @return int Events that may be processed right after their webhook at the same time (0 = never inline).
     */
    public function getMaxImmediateProcessing(): int
    {
        $value = $this->scopeConfig->getValue(self::XML_PATH_MAX_IMMEDIATE);
        return $value === null || $value === '' ? 4 : max(0, (int)$value);
    }

    /**
     * @param string $sourceCode Must be a code registered in the source pool (never raw request input).
     * @return bool
     */
    public function isSourceEnabled(string $sourceCode): bool
    {
        return $this->scopeConfig->isSetFlag($this->getSourcePath($sourceCode, self::SOURCE_FIELD_ENABLED));
    }

    /**
     * @param string $sourceCode
     * @return string Empty when not configured.
     */
    public function getSourceAuthHeader(string $sourceCode): string
    {
        return trim((string)$this->scopeConfig->getValue(
            $this->getSourcePath($sourceCode, self::SOURCE_FIELD_AUTH_HEADER)
        ));
    }

    /**
     * @param string $sourceCode
     * @return string Decrypted secret; empty when not configured.
     */
    public function getSourceAuthSecret(string $sourceCode): string
    {
        $stored = (string)$this->scopeConfig->getValue(
            $this->getSourcePath($sourceCode, self::SOURCE_FIELD_AUTH_SECRET)
        );
        return $stored === '' ? '' : trim($this->encryptor->decrypt($stored));
    }

    /**
     * @param string $sourceCode
     * @return string[] IPs / CIDR ranges; empty means "any sender".
     */
    public function getSourceAllowedIps(string $sourceCode): array
    {
        return $this->cidrMatcher->parseList((string)$this->scopeConfig->getValue(
            $this->getSourcePath($sourceCode, self::SOURCE_FIELD_ALLOWED_IPS)
        ));
    }

    /**
     * @param string $sourceCode
     * @return int
     */
    public function getSourceMaxPayloadBytes(string $sourceCode): int
    {
        $kb = (int)$this->scopeConfig->getValue($this->getSourcePath($sourceCode, self::SOURCE_FIELD_MAX_PAYLOAD_KB));
        // Capped: the body is read into memory and stored in a MEDIUMTEXT column.
        return min($kb > 0 ? $kb : self::DEFAULT_MAX_PAYLOAD_KB, self::MAX_PAYLOAD_KB) * 1024;
    }

    /**
     * @return int 0 keeps forever.
     */
    public function getEventRetentionDays(): int
    {
        return max(0, (int)$this->scopeConfig->getValue(self::XML_PATH_EVENT_RETENTION_DAYS));
    }

    /**
     * @return int 0 keeps forever.
     */
    public function getAlertRetentionDays(): int
    {
        return max(0, (int)$this->scopeConfig->getValue(self::XML_PATH_ALERT_RETENTION_DAYS));
    }

    /**
     * @return int 0 keeps forever.
     */
    public function getAuditRetentionDays(): int
    {
        return max(0, (int)$this->scopeConfig->getValue(self::XML_PATH_AUDIT_RETENTION_DAYS));
    }

    /**
     * @param string|null $sourcePriority As normalized by the source (e.g. "CRITICAL").
     * @return int Base severity level for it.
     */
    public function getPriorityLevel(?string $sourcePriority): int
    {
        $field = self::PRIORITY_FIELDS[strtoupper((string)$sourcePriority)] ?? self::PRIORITY_FIELD_UNKNOWN;
        return $this->readLevel(self::XML_PATH_PRIORITY_LEVEL_PREFIX . $field, Severity::LOW);
    }

    /**
     * @return array<string, int> Text contained in the condition name => level, in configured order.
     */
    public function getConditionLevels(): array
    {
        return $this->parseConditionLevels((string)$this->scopeConfig->getValue(self::XML_PATH_CONDITION_LEVELS));
    }

    /**
     * Also used by the backend model to validate the field before saving.
     *
     * @param string $value One "text = level" per line.
     * @param string[] $invalidLines Filled with the lines that could not be parsed.
     * @return array<string, int>
     */
    public function parseConditionLevels(string $value, array &$invalidLines = []): array
    {
        $levels = [];
        foreach (preg_split('/\R/', $value) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }
            [$text, $level] = $this->parseConditionLine($line);
            if ($level === null) {
                $invalidLines[] = $line;
                continue;
            }
            $levels[$text] ??= $level;
        }
        return $levels;
    }

    /**
     * @param string $line "text = level"; the last "=" separates them.
     * @return array{0: string, 1: int|null} Text and level; null level if the line is invalid.
     */
    private function parseConditionLine(string $line): array
    {
        $separator = strrpos($line, '=');
        if ($separator === false) {
            return ['', null];
        }
        $text = trim(substr($line, 0, $separator));
        return [$text, $text === '' ? null : Severity::fromCode(substr($line, $separator + 1))];
    }

    /**
     * @return int Highest level a finding not attributed to any subject can raise an alert to.
     */
    public function getUnattributedMaxLevel(): int
    {
        return $this->readLevel(self::XML_PATH_UNATTRIBUTED_MAX_LEVEL, Severity::MEDIUM);
    }

    /**
     * @param string $ruleCode
     * @return int Severity level, or Severity::DISABLED.
     */
    public function getRuleLevel(string $ruleCode): int
    {
        $value = $this->scopeConfig->getValue(self::XML_PATH_RULE_PREFIX . $ruleCode . '_level');
        if ($value === null || $value === '' || (int)$value === Severity::DISABLED) {
            return Severity::DISABLED;
        }
        return Severity::isValid((int)$value) ? (int)$value : Severity::DISABLED;
    }

    /**
     * @param string $ruleCode
     * @return string[] Case-insensitive regular expressions, ready for preg_match(); invalid ones are skipped.
     */
    public function getRulePatterns(string $ruleCode): array
    {
        if (!isset($this->rulePatterns[$ruleCode])) {
            $this->rulePatterns[$ruleCode] = $this->compilePatterns(
                (string)$this->scopeConfig->getValue(self::XML_PATH_RULE_PREFIX . $ruleCode . '_patterns')
            );
        }
        return $this->rulePatterns[$ruleCode];
    }

    /**
     * Also used by the backend model to validate the field before saving.
     *
     * @param string $value One pattern per line (without delimiters); lines starting with "#" are comments.
     * @param string[] $invalidLines Filled with the lines that are not valid regular expressions.
     * @return string[]
     */
    public function compilePatterns(string $value, array &$invalidLines = []): array
    {
        $patterns = [];
        foreach (preg_split('/\R/', $value) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }
            $pattern = '#' . str_replace('#', '\\#', $line) . '#i';
            if (!$this->isSafePattern($pattern)) {
                $invalidLines[] = $line;
                continue;
            }
            $patterns[] = $pattern;
        }
        return $patterns;
    }

    /**
     * A pattern must compile and finish on worst-case inputs of the maximum length the rules see:
     * PCRE gives up (returns false) on catastrophic backtracking, and the rules would then treat the
     * attack URL as "no match". Better to refuse the pattern when it is saved.
     *
     * @param string $pattern Delimited pattern.
     * @return bool
     */
    private function isSafePattern(string $pattern): bool
    {
        // phpcs:ignore Generic.PHP.NoSilencedErrors -- an invalid pattern only has to be detected here
        if (@preg_match($pattern, '') === false) {
            return false;
        }
        foreach (self::PATTERN_PROBES as $probe) {
            $subject = str_repeat($probe, intdiv(1024, strlen($probe)));
            // phpcs:ignore Generic.PHP.NoSilencedErrors -- a backtrack-limit failure is the signal we want
            // With and without a final character that breaks the match: that is where nested quantifiers explode.
            if (@preg_match($pattern, $subject) === false || @preg_match($pattern, $subject . '!') === false) {
                return false;
            }
        }
        return true;
    }

    /**
     * @return int
     */
    public function getErrorRatioMinRequests(): int
    {
        return max(1, (int)$this->scopeConfig->getValue(self::XML_PATH_ERROR_RATIO_MIN_REQUESTS));
    }

    /**
     * @return float
     */
    public function getErrorRatioMinPercent(): float
    {
        return min(100.0, max(0.0, (float)$this->scopeConfig->getValue(self::XML_PATH_ERROR_RATIO_MIN_PERCENT)));
    }

    /**
     * @return bool
     */
    public function isNotificationEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_NOTIFICATION_ENABLED);
    }

    /**
     * @return string[] Valid email addresses.
     */
    public function getNotificationRecipients(): array
    {
        return $this->parseEmailList((string)$this->scopeConfig->getValue(self::XML_PATH_NOTIFICATION_RECIPIENTS));
    }

    /**
     * Also used by the backend model to validate the field before saving.
     *
     * @param string $value Comma (or line) separated addresses.
     * @param string[] $invalid Filled with the entries that are not valid addresses.
     * @return string[]
     */
    public function parseEmailList(string $value, array &$invalid = []): array
    {
        $emails = [];
        foreach (preg_split('/[\s,;]+/', $value, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $entry) {
            if (filter_var($entry, FILTER_VALIDATE_EMAIL) === false) {
                $invalid[] = $entry;
                continue;
            }
            $emails[strtolower($entry)] = $entry;
        }
        return array_values($emails);
    }

    /**
     * @return string Store email identity ("general", "support"...).
     */
    public function getNotificationSender(): string
    {
        return (string)$this->scopeConfig->getValue(self::XML_PATH_NOTIFICATION_SENDER) ?: 'general';
    }

    /**
     * @param int $level
     * @return string One of the NotificationAction constants.
     */
    public function getLevelAction(int $level): string
    {
        $action = (string)$this->scopeConfig->getValue(
            self::XML_PATH_NOTIFICATION_ACTION_PREFIX . Severity::getCode($level)
        );
        return in_array($action, [NotificationAction::DIGEST, NotificationAction::EMAIL], true)
            ? $action
            : NotificationAction::NONE;
    }

    /**
     * @return bool Whether the closure of an alert that was emailed is emailed too.
     */
    public function isClosedNotificationEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_NOTIFICATION_CLOSED);
    }

    /**
     * @return int Alert emails per hour before the rest goes to the digest (0 = no limit). Emails about an
     *     automatic block are never held back.
     */
    public function getMaxEmailsPerHour(): int
    {
        return max(0, (int)$this->scopeConfig->getValue(self::XML_PATH_NOTIFICATION_MAX_PER_HOUR));
    }

    /**
     * @return string
     */
    public function getAlertTemplate(): string
    {
        return (string)$this->scopeConfig->getValue(self::XML_PATH_ALERT_TEMPLATE);
    }

    /**
     * @return string
     */
    public function getDigestTemplate(): string
    {
        return (string)$this->scopeConfig->getValue(self::XML_PATH_DIGEST_TEMPLATE);
    }

    /**
     * @return bool
     */
    public function isAiEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_AI_PREFIX . 'enabled');
    }

    /**
     * @return string One of the LlmProvider constants.
     */
    public function getAiProvider(): string
    {
        return $this->aiValue('provider') ?: LlmProvider::OPENAI_COMPATIBLE;
    }

    /**
     * @return string|null
     */
    public function getAiBaseUrl(): ?string
    {
        return $this->aiValue('base_url') ?: null;
    }

    /**
     * @return string
     */
    public function getAiModel(): string
    {
        return $this->aiValue('model');
    }

    /**
     * @return string|null Decrypted API key.
     */
    public function getAiApiKey(): ?string
    {
        $stored = $this->aiValue('api_key');
        return $stored === '' ? null : (trim($this->encryptor->decrypt($stored)) ?: null);
    }

    /**
     * @return int Seconds.
     */
    public function getAiTimeout(): int
    {
        return min(120, max(5, (int)$this->aiValue('timeout')));
    }

    /**
     * @return int
     */
    public function getAiMaxTokens(): int
    {
        return min(8000, max(200, (int)$this->aiValue('max_tokens')));
    }

    /**
     * @return float
     */
    public function getAiTemperature(): float
    {
        return min(1.0, max(0.0, (float)$this->aiValue('temperature')));
    }

    /**
     * @return string One of the StructuredOutputMode constants.
     */
    public function getAiStructuredOutput(): string
    {
        $mode = $this->aiValue('structured_output');
        return in_array($mode, [StructuredOutputMode::JSON_OBJECT, StructuredOutputMode::PROMPT], true)
            ? $mode
            : StructuredOutputMode::JSON_SCHEMA;
    }

    /**
     * @return int Alerts below this severity are not sent to the AI.
     */
    public function getAiMinSeverity(): int
    {
        return $this->readLevel(self::XML_PATH_AI_PREFIX . 'min_severity', Severity::MEDIUM);
    }

    /**
     * @return int 0 means no limit.
     */
    public function getAiMaxCallsPerHour(): int
    {
        return max(0, (int)$this->aiValue('max_calls_per_hour'));
    }

    /**
     * @return int 0 means no limit.
     */
    public function getAiMaxTokensPerHour(): int
    {
        return max(0, (int)$this->aiValue('max_tokens_per_hour'));
    }

    /**
     * @return string One of the IpDisclosure constants.
     */
    public function getAiIpDisclosure(): string
    {
        $mode = $this->aiValue('ip_disclosure');
        return in_array($mode, [IpDisclosure::FULL, IpDisclosure::NONE], true) ? $mode : IpDisclosure::PREFIX;
    }

    /**
     * @return string Free text written by the administrator (trusted).
     */
    public function getAiBusinessContext(): string
    {
        return $this->aiValue('business_context');
    }

    /**
     * @return string Default locale, e.g. "es_ES".
     */
    public function getLocaleCode(): string
    {
        return (string)$this->scopeConfig->getValue(self::XML_PATH_LOCALE) ?: 'en_US';
    }

    /**
     * @return bool Whether the mitigation guide is shown in the alert and the emails.
     */
    public function isMitigationEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_MITIGATION_PREFIX . 'enabled');
    }

    /**
     * @return string Playbook code of the platform in front of the store.
     */
    public function getMitigationPlatform(): string
    {
        return $this->getMitigationSetting('platform') ?: 'fastly';
    }

    /**
     * @return int Without AI, subjects at or above this level get a block suggestion.
     */
    public function getMitigationBlockMinSeverity(): int
    {
        return $this->readLevel(self::XML_PATH_MITIGATION_PREFIX . 'block_min_severity', Severity::HIGH);
    }

    /**
     * @return int
     */
    public function getMitigationReviewDays(): int
    {
        return max(1, (int)$this->getMitigationSetting('review_days') ?: 30);
    }

    /**
     * @param string $field Field of the "mitigation" group (platform-specific settings).
     * @return string
     */
    public function getMitigationSetting(string $field): string
    {
        return trim((string)$this->scopeConfig->getValue(self::XML_PATH_MITIGATION_PREFIX . $field));
    }

    /**
     * @return bool Whether one-click blocking in Fastly is enabled.
     */
    public function isFastlyBlockEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_BLOCK_PREFIX . 'enabled');
    }

    /**
     * @return string
     */
    public function getFastlyServiceId(): string
    {
        if ($this->usesOwnFastlyCredentials()) {
            return $this->blockValue('service_id');
        }
        return trim((string)$this->scopeConfig->getValue(self::XML_PATH_FASTLY_CDN_SERVICE_ID));
    }

    /**
     * @return string
     */
    public function getFastlyApiToken(): string
    {
        if ($this->usesOwnFastlyCredentials()) {
            $stored = $this->blockValue('api_token');
            return $stored === '' ? '' : trim($this->encryptor->decrypt($stored));
        }
        return trim((string)$this->scopeConfig->getValue(self::XML_PATH_FASTLY_CDN_API_KEY));
    }

    /**
     * @return string
     */
    public function getFastlyApiBaseUrl(): string
    {
        return $this->blockValue('api_base_url') ?: self::DEFAULT_FASTLY_API;
    }

    /**
     * @return string Edge ACL whose entries are blocked by the VCL.
     */
    public function getFastlyBlocklistAcl(): string
    {
        return $this->getMitigationSetting('fastly_blocklist_acl') ?: 'magelion_blocklist';
    }

    /**
     * @return string Edge Dictionary of the other block rules (user agents, fingerprints, paths).
     */
    public function getFastlyRulesDictionary(): string
    {
        return $this->getMitigationSetting('fastly_rules_dictionary') ?: 'magelion_block_rules';
    }

    /**
     * @return string Edge ACL of addresses that are never blocked.
     */
    public function getFastlyAllowlistAcl(): string
    {
        return $this->getMitigationSetting('fastly_allowlist_acl');
    }

    /**
     * @return int
     */
    public function getBlockDefaultTtlHours(): int
    {
        return max(1, (int)$this->blockValue('default_ttl_hours') ?: 24);
    }

    /**
     * @return int
     */
    public function getBlockMaxTtlDays(): int
    {
        return max(1, (int)$this->blockValue('max_ttl_days') ?: 90);
    }

    /**
     * @return string[] Addresses / CIDR ranges that must never be blocked.
     */
    public function getBlockAllowlist(): array
    {
        return $this->cidrMatcher->parseList($this->blockValue('allowlist'));
    }

    /**
     * @return int Days of orders checked for the address; 0 disables the check.
     */
    public function getRecentOrdersDays(): int
    {
        return max(0, (int)$this->blockValue('recent_orders_days'));
    }

    /**
     * @return bool
     */
    public function isAutoBlockEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_AUTOBLOCK_PREFIX . 'enabled');
    }

    /**
     * @return bool False = dry run: decisions are recorded ("would block") but nothing is written to Fastly.
     */
    public function isAutoBlockLive(): bool
    {
        return $this->autoBlockValue('mode') === self::AUTOBLOCK_MODE_LIVE;
    }

    /**
     * @return int
     */
    public function getAutoBlockMinSeverity(): int
    {
        return $this->readLevel(self::XML_PATH_AUTOBLOCK_PREFIX . 'min_severity', Severity::CRITICAL);
    }

    /**
     * @return float Minimum AI confidence in a "malicious" verdict.
     */
    public function getAutoBlockMinConfidence(): float
    {
        $value = $this->autoBlockValue('min_ai_confidence');
        return $value === '' ? 0.9 : min(1.0, max(0.5, (float)$value));
    }

    /**
     * @return bool Whether the AI must also recommend "block" (not just rate it malicious).
     */
    public function isAutoBlockAiRecommendationRequired(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_AUTOBLOCK_PREFIX . 'require_ai_block');
    }

    /**
     * @return bool Automatic blocking of the paths probed by an automatically blockable IP.
     */
    public function isAutoBlockPathsEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_AUTOBLOCK_PREFIX . 'paths');
    }

    /**
     * @return bool Automatic blocking of user agents the AI chose to block.
     */
    public function isAutoBlockUserAgentsEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_AUTOBLOCK_PREFIX . 'user_agents');
    }

    /**
     * @return int Circuit breaker: automatic blocks per hour (at least 1).
     */
    public function getAutoBlockMaxPerHour(): int
    {
        return max(1, (int)$this->autoBlockValue('max_per_hour') ?: 10);
    }

    /**
     * @return int[] Block duration in hours for the 1st, 2nd, 3rd... automatic block of an address.
     */
    public function getAutoBlockTtlSteps(): array
    {
        $steps = array_values(array_filter(
            array_map('intval', preg_split('/[\s,]+/', $this->autoBlockValue('ttl_steps')) ?: []),
            static fn(int $hours): bool => $hours > 0
        ));
        return $steps ?: [24, 168, 720];
    }

    /**
     * @return bool
     */
    public function isNerdGraphVerificationEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_NERDGRAPH_PREFIX . 'enabled');
    }

    /**
     * @return int
     */
    public function getNerdGraphAccountId(): int
    {
        return (int)$this->nerdGraphValue('account_id');
    }

    /**
     * @return string Decrypted User API key.
     */
    public function getNerdGraphApiKey(): string
    {
        $stored = $this->nerdGraphValue('api_key');
        return $stored === '' ? '' : trim($this->encryptor->decrypt($stored));
    }

    /**
     * @return string GraphQL endpoint of the configured region (or the override for a test double).
     */
    public function getNerdGraphEndpoint(): string
    {
        return $this->nerdGraphValue('endpoint_override')
            ?: self::NERDGRAPH_ENDPOINTS[$this->nerdGraphValue('region')] ?? self::NERDGRAPH_ENDPOINTS['us'];
    }

    /**
     * @return string NRQL with a "{ip}" placeholder.
     */
    public function getNerdGraphNrql(): string
    {
        $nrql = $this->nerdGraphValue('nrql');
        return str_contains($nrql, '{ip}') ? $nrql : self::DEFAULT_NERDGRAPH_NRQL;
    }

    /**
     * @return int
     */
    public function getNerdGraphMinRequests(): int
    {
        return max(1, (int)$this->nerdGraphValue('min_requests') ?: 50);
    }

    /**
     * @param string $field
     * @return string
     */
    private function nerdGraphValue(string $field): string
    {
        return trim((string)$this->scopeConfig->getValue(self::XML_PATH_NERDGRAPH_PREFIX . $field));
    }

    /**
     * @param string $field
     * @return string
     */
    private function autoBlockValue(string $field): string
    {
        return trim((string)$this->scopeConfig->getValue(self::XML_PATH_AUTOBLOCK_PREFIX . $field));
    }

    /**
     * @return bool
     */
    private function usesOwnFastlyCredentials(): bool
    {
        return $this->blockValue('credentials_source') === self::CREDENTIALS_OWN;
    }

    /**
     * @param string $field
     * @return string
     */
    private function blockValue(string $field): string
    {
        return trim((string)$this->scopeConfig->getValue(self::XML_PATH_BLOCK_PREFIX . $field));
    }

    /**
     * @param string $field
     * @return string
     */
    private function aiValue(string $field): string
    {
        return trim((string)$this->scopeConfig->getValue(self::XML_PATH_AI_PREFIX . $field));
    }

    /**
     * @param string $path
     * @param int $default
     * @return int
     */
    private function readLevel(string $path, int $default): int
    {
        $value = $this->scopeConfig->getValue($path);
        return $value !== null && $value !== '' && Severity::isValid((int)$value) ? (int)$value : $default;
    }

    /**
     * @param string $sourceCode
     * @param string $field
     * @return string
     */
    private function getSourcePath(string $sourceCode, string $field): string
    {
        return self::XML_PATH_SOURCE_PREFIX . $sourceCode . '/' . $field;
    }
}

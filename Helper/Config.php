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
use Magento\Framework\App\Filesystem\DirectoryList;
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
    private const XML_PATH_BLOCK_NGINX_PREFIX = 'magelion_aisentinel/block_nginx/';
    private const XML_PATH_BLOCK_CLOUDFLARE_PREFIX = 'magelion_aisentinel/block_cloudflare/';
    private const XML_PATH_PATH_RULES_PREFIX = 'magelion_aisentinel/path_rules/';
    private const DEFAULT_NGINX_BLOCKLIST_FILE = 'var/aisentinel/nginx-blocklist.conf';
    private const DEFAULT_NGINX_ALLOWLIST_FILE = 'var/aisentinel/nginx-allowlist.conf';
    private const DEFAULT_NGINX_PATH_RULES_FILE = 'var/aisentinel/nginx-path-rules.conf';
    private const DEFAULT_CLOUDFLARE_ALLOWLIST = 'aisentinel_allowlist';
    private const DEFAULT_FASTLY_PATH_RULES_SNIPPET = 'magelion_path_rules';
    private const DEFAULT_CLOUDFLARE_API = 'https://api.cloudflare.com/client/v4';
    private const DEFAULT_CLOUDFLARE_LIST = 'aisentinel_blocklist';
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
     * @param DirectoryList $directoryList
     */
    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly EncryptorInterface $encryptor,
        private readonly CidrMatcher $cidrMatcher,
        private readonly DirectoryList $directoryList
    ) {
    }

    /**
     * Checks whether the module is enabled.
     *
     * @return bool
     */
    public function isEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_ENABLED);
    }

    /**
     * Checks whether webhook events are processed right after being received.
     *
     * @return bool Whether the webhook processes each event right after answering.
     */
    public function isImmediateProcessingEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_PROCESS_IMMEDIATELY);
    }

    /**
     * Returns the maximum number of events accepted per minute.
     *
     * @return int 0 means no limit.
     */
    public function getMaxEventsPerMinute(): int
    {
        return max(0, (int)$this->scopeConfig->getValue(self::XML_PATH_MAX_EVENTS_PER_MINUTE));
    }

    /**
     * Returns the validated name of the header that carries the client IP.
     *
     * @return string Header that carries the real client address behind the CDN ("" = connection address).
     */
    public function getClientIpHeader(): string
    {
        $header = trim((string)$this->scopeConfig->getValue(self::XML_PATH_CLIENT_IP_HEADER));
        return preg_match('/^[A-Za-z0-9-]{1,64}$/', $header) === 1 ? $header : '';
    }

    /**
     * Returns how many events may be processed inline at the same time (default 4).
     *
     * @return int Events that may be processed right after their webhook at the same time (0 = never inline).
     */
    public function getMaxImmediateProcessing(): int
    {
        $value = $this->scopeConfig->getValue(self::XML_PATH_MAX_IMMEDIATE);
        return $value === null || $value === '' ? 4 : max(0, (int)$value);
    }

    /**
     * Checks whether the given inbound source is enabled.
     *
     * @param string $sourceCode Must be a code registered in the source pool (never raw request input).
     * @return bool
     */
    public function isSourceEnabled(string $sourceCode): bool
    {
        return $this->scopeConfig->isSetFlag($this->getSourcePath($sourceCode, self::SOURCE_FIELD_ENABLED));
    }

    /**
     * Returns the authentication header name configured for the source.
     *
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
     * Returns the decrypted authentication secret of the source.
     *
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
     * Returns the IPs and CIDR ranges allowed to send events to the source.
     *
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
     * Returns the maximum webhook payload size of the source in bytes, capped at 4 MB.
     *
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
     * Returns how many days received events are kept.
     *
     * @return int 0 keeps forever.
     */
    public function getEventRetentionDays(): int
    {
        return max(0, (int)$this->scopeConfig->getValue(self::XML_PATH_EVENT_RETENTION_DAYS));
    }

    /**
     * Returns how many days alerts are kept.
     *
     * @return int 0 keeps forever.
     */
    public function getAlertRetentionDays(): int
    {
        return max(0, (int)$this->scopeConfig->getValue(self::XML_PATH_ALERT_RETENTION_DAYS));
    }

    /**
     * Returns how many days audit log entries are kept.
     *
     * @return int 0 keeps forever.
     */
    public function getAuditRetentionDays(): int
    {
        return max(0, (int)$this->scopeConfig->getValue(self::XML_PATH_AUDIT_RETENTION_DAYS));
    }

    /**
     * Returns the configured severity level for a source priority.
     *
     * @param string|null $sourcePriority As normalized by the source (e.g. "CRITICAL").
     * @return int Base severity level for it.
     */
    public function getPriorityLevel(?string $sourcePriority): int
    {
        $field = self::PRIORITY_FIELDS[strtoupper((string)$sourcePriority)] ?? self::PRIORITY_FIELD_UNKNOWN;
        return $this->readLevel(self::XML_PATH_PRIORITY_LEVEL_PREFIX . $field, Severity::LOW);
    }

    /**
     * Returns the configured severity levels by condition name text.
     *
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
     * Splits a "text = level" line into its text and severity level.
     *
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
     * Returns the maximum level of an alert raised by an unattributed finding.
     *
     * @return int Highest level a finding not attributed to any subject can raise an alert to.
     */
    public function getUnattributedMaxLevel(): int
    {
        return $this->readLevel(self::XML_PATH_UNATTRIBUTED_MAX_LEVEL, Severity::MEDIUM);
    }

    /**
     * Returns the configured severity level of a detection rule.
     *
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
     * Returns the compiled patterns of a detection rule, cached per rule.
     *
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
            // With and without a final character that breaks the match: that is where nested quantifiers explode.
            // phpcs:ignore Generic.PHP.NoSilencedErrors -- a backtrack-limit failure is the signal we want
            if (@preg_match($pattern, $subject) === false || @preg_match($pattern, $subject . '!') === false) {
                return false;
            }
        }
        return true;
    }

    /**
     * Returns the minimum number of requests before the error ratio rule applies.
     *
     * @return int
     */
    public function getErrorRatioMinRequests(): int
    {
        return max(1, (int)$this->scopeConfig->getValue(self::XML_PATH_ERROR_RATIO_MIN_REQUESTS));
    }

    /**
     * Returns the minimum error percentage (0-100) that triggers the error ratio rule.
     *
     * @return float
     */
    public function getErrorRatioMinPercent(): float
    {
        return min(100.0, max(0.0, (float)$this->scopeConfig->getValue(self::XML_PATH_ERROR_RATIO_MIN_PERCENT)));
    }

    /**
     * Checks whether email notifications are enabled.
     *
     * @return bool
     */
    public function isNotificationEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_NOTIFICATION_ENABLED);
    }

    /**
     * Returns the configured notification recipients.
     *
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
     * Returns the store email identity used as sender, "general" by default.
     *
     * @return string Store email identity ("general", "support"...).
     */
    public function getNotificationSender(): string
    {
        return (string)$this->scopeConfig->getValue(self::XML_PATH_NOTIFICATION_SENDER) ?: 'general';
    }

    /**
     * Returns the notification action configured for a severity level.
     *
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
     * Checks whether closing a notified alert sends an email.
     *
     * @return bool Whether the closure of an alert that was emailed is emailed too.
     */
    public function isClosedNotificationEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_NOTIFICATION_CLOSED);
    }

    /**
     * Returns the maximum number of alert emails sent per hour.
     *
     * @return int Alert emails per hour before the rest goes to the digest (0 = no limit). Emails about an
     *     automatic block are never held back.
     */
    public function getMaxEmailsPerHour(): int
    {
        return max(0, (int)$this->scopeConfig->getValue(self::XML_PATH_NOTIFICATION_MAX_PER_HOUR));
    }

    /**
     * Returns the email template identifier of the alert notification.
     *
     * @return string
     */
    public function getAlertTemplate(): string
    {
        return (string)$this->scopeConfig->getValue(self::XML_PATH_ALERT_TEMPLATE);
    }

    /**
     * Returns the email template identifier of the digest notification.
     *
     * @return string
     */
    public function getDigestTemplate(): string
    {
        return (string)$this->scopeConfig->getValue(self::XML_PATH_DIGEST_TEMPLATE);
    }

    /**
     * Checks whether AI analysis is enabled.
     *
     * @return bool
     */
    public function isAiEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_AI_PREFIX . 'enabled');
    }

    /**
     * Returns the configured LLM provider, OpenAI-compatible by default.
     *
     * @return string One of the LlmProvider constants.
     */
    public function getAiProvider(): string
    {
        return $this->aiValue('provider') ?: LlmProvider::OPENAI_COMPATIBLE;
    }

    /**
     * Returns the base URL of the LLM API, or null when not configured.
     *
     * @return string|null
     */
    public function getAiBaseUrl(): ?string
    {
        return $this->aiValue('base_url') ?: null;
    }

    /**
     * Returns the configured LLM model name.
     *
     * @return string
     */
    public function getAiModel(): string
    {
        return $this->aiValue('model');
    }

    /**
     * Returns the decrypted LLM API key, or null when not configured.
     *
     * @return string|null Decrypted API key.
     */
    public function getAiApiKey(): ?string
    {
        $stored = $this->aiValue('api_key');
        return $stored === '' ? null : (trim($this->encryptor->decrypt($stored)) ?: null);
    }

    /**
     * Returns the LLM request timeout, between 5 and 120 seconds.
     *
     * @return int Seconds.
     */
    public function getAiTimeout(): int
    {
        return min(120, max(5, (int)$this->aiValue('timeout')));
    }

    /**
     * Returns the maximum number of tokens of an LLM answer (200-8000).
     *
     * @return int
     */
    public function getAiMaxTokens(): int
    {
        return min(8000, max(200, (int)$this->aiValue('max_tokens')));
    }

    /**
     * Returns the LLM sampling temperature, between 0 and 1.
     *
     * @return float
     */
    public function getAiTemperature(): float
    {
        return min(1.0, max(0.0, (float)$this->aiValue('temperature')));
    }

    /**
     * Returns the structured output mode used to request the LLM verdict.
     *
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
     * Returns the minimum severity of an alert to be analyzed by the AI.
     *
     * @return int Alerts below this severity are not sent to the AI.
     */
    public function getAiMinSeverity(): int
    {
        return $this->readLevel(self::XML_PATH_AI_PREFIX . 'min_severity', Severity::MEDIUM);
    }

    /**
     * Returns the maximum number of LLM calls per hour.
     *
     * @return int 0 means no limit.
     */
    public function getAiMaxCallsPerHour(): int
    {
        return max(0, (int)$this->aiValue('max_calls_per_hour'));
    }

    /**
     * Returns the maximum number of LLM tokens consumed per hour.
     *
     * @return int 0 means no limit.
     */
    public function getAiMaxTokensPerHour(): int
    {
        return max(0, (int)$this->aiValue('max_tokens_per_hour'));
    }

    /**
     * Returns how much of the client IP addresses is disclosed to the AI.
     *
     * @return string One of the IpDisclosure constants.
     */
    public function getAiIpDisclosure(): string
    {
        $mode = $this->aiValue('ip_disclosure');
        return in_array($mode, [IpDisclosure::FULL, IpDisclosure::NONE], true) ? $mode : IpDisclosure::PREFIX;
    }

    /**
     * Returns the business context added to the AI prompt.
     *
     * @return string Free text written by the administrator (trusted).
     */
    public function getAiBusinessContext(): string
    {
        return $this->aiValue('business_context');
    }

    /**
     * Returns the default locale code, "en_US" when not set.
     *
     * @return string Default locale, e.g. "es_ES".
     */
    public function getLocaleCode(): string
    {
        return (string)$this->scopeConfig->getValue(self::XML_PATH_LOCALE) ?: 'en_US';
    }

    /**
     * Checks whether the mitigation guide is enabled.
     *
     * @return bool Whether the mitigation guide is shown in the alert and the emails.
     */
    public function isMitigationEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_MITIGATION_PREFIX . 'enabled');
    }

    /**
     * Returns the mitigation platform code, "fastly" by default.
     *
     * @return string Playbook code of the platform in front of the store.
     */
    public function getMitigationPlatform(): string
    {
        return $this->getMitigationSetting('platform') ?: 'fastly';
    }

    /**
     * Returns the minimum severity for a block suggestion without AI.
     *
     * @return int Without AI, subjects at or above this level get a block suggestion.
     */
    public function getMitigationBlockMinSeverity(): int
    {
        return $this->readLevel(self::XML_PATH_MITIGATION_PREFIX . 'block_min_severity', Severity::HIGH);
    }

    /**
     * Returns after how many days a mitigation should be reviewed (default 30).
     *
     * @return int
     */
    public function getMitigationReviewDays(): int
    {
        return max(1, (int)$this->getMitigationSetting('review_days') ?: 30);
    }

    /**
     * Returns a trimmed setting of the mitigation group.
     *
     * @param string $field Field of the "mitigation" group (platform-specific settings).
     * @return string
     */
    public function getMitigationSetting(string $field): string
    {
        return trim((string)$this->scopeConfig->getValue(self::XML_PATH_MITIGATION_PREFIX . $field));
    }

    /**
     * Checks whether blocking in the configured backend is enabled.
     *
     * @return bool Whether blocking (manual and automatic) in the configured backend is enabled.
     */
    public function isBlockEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_BLOCK_PREFIX . 'enabled');
    }

    /**
     * Checks whether blocking is enabled.
     *
     * @return bool
     * @deprecated Blocking is not Fastly-only anymore.
     * @see isBlockEnabled()
     */
    public function isFastlyBlockEnabled(): bool
    {
        return $this->isBlockEnabled();
    }

    /**
     * Returns the configured block backend code, "fastly" by default.
     *
     * @return string Code of the block backend (fastly, nginx, cloudflare or one added by another module).
     */
    public function getBlockBackend(): string
    {
        return $this->blockValue('backend') ?: 'fastly';
    }

    /**
     * Returns the validated absolute path of the nginx blocklist file.
     *
     * @return string Absolute path of the nginx blocklist file; empty if the configured path is not valid.
     */
    public function getNginxBlocklistFile(): string
    {
        return $this->resolveNginxFile('file', self::DEFAULT_NGINX_BLOCKLIST_FILE);
    }

    /**
     * Returns the validated absolute path of the nginx allowlist file.
     *
     * @return string Absolute path of the "geo" file of allowlisted addresses; empty if the path is not valid.
     */
    public function getNginxAllowlistFile(): string
    {
        return $this->resolveNginxFile('allowlist_file', self::DEFAULT_NGINX_ALLOWLIST_FILE);
    }

    /**
     * Returns the validated absolute path of the nginx path rules file.
     *
     * @return string Absolute path of the "map" file of path rules; empty if the path is not valid.
     */
    public function getNginxPathRulesFile(): string
    {
        return $this->resolveNginxFile('path_rules_file', self::DEFAULT_NGINX_PATH_RULES_FILE);
    }

    /**
     * Returns the maximum seconds nginx may take to reload the blocklist (default 60).
     *
     * @return int Seconds nginx may take to reload a changed blocklist before the check fails.
     */
    public function getNginxReloadMaxDelay(): int
    {
        $value = trim((string)$this->scopeConfig->getValue(self::XML_PATH_BLOCK_NGINX_PREFIX . 'reload_max_delay'));
        return $value === '' ? 60 : max(5, (int)$value);
    }

    /**
     * Returns the Cloudflare account ID.
     *
     * @return string
     */
    public function getCloudflareAccountId(): string
    {
        return $this->cloudflareValue('account_id');
    }

    /**
     * Returns the Cloudflare zone ID.
     *
     * @return string
     */
    public function getCloudflareZoneId(): string
    {
        return $this->cloudflareValue('zone_id');
    }

    /**
     * Returns the decrypted Cloudflare API token.
     *
     * @return string
     */
    public function getCloudflareApiToken(): string
    {
        $stored = $this->cloudflareValue('api_token');
        return $stored === '' ? '' : trim($this->encryptor->decrypt($stored));
    }

    /**
     * Returns the name of the Cloudflare IP list used as blocklist.
     *
     * @return string Account IP list that a custom WAF rule blocks.
     */
    public function getCloudflareListName(): string
    {
        return $this->cloudflareValue('list_name') ?: self::DEFAULT_CLOUDFLARE_LIST;
    }

    /**
     * Returns the name of the Cloudflare IP list used as allowlist.
     *
     * @return string Account IP list of addresses that the module's WAF rules never block.
     */
    public function getCloudflareAllowlistName(): string
    {
        return $this->cloudflareValue('allowlist_name') ?: self::DEFAULT_CLOUDFLARE_ALLOWLIST;
    }

    /**
     * Returns the name of the Fastly dynamic VCL snippet where path rules are published.
     *
     * @return string
     */
    public function getFastlyPathRulesSnippet(): string
    {
        return $this->blockValue('path_rules_snippet') ?: self::DEFAULT_FASTLY_PATH_RULES_SNIPPET;
    }

    /**
     * Checks whether path rules are published to the block backend.
     *
     * @return bool
     */
    public function isPathRulesEnabled(): bool
    {
        return $this->isBlockEnabled()
            && $this->scopeConfig->isSetFlag(self::XML_PATH_PATH_RULES_PREFIX . 'enabled');
    }

    /**
     * Checks whether allowlisted addresses skip the path rules.
     *
     * @return bool
     */
    public function isPathRulesAllowlistExempt(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_PATH_RULES_PREFIX . 'exempt_allowlist');
    }

    /**
     * Returns the Cloudflare API base URL.
     *
     * @return string
     */
    public function getCloudflareApiBaseUrl(): string
    {
        return $this->cloudflareValue('api_base_url') ?: self::DEFAULT_CLOUDFLARE_API;
    }

    /**
     * Returns the Fastly service ID, from the own settings or from Fastly_Cdn.
     *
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
     * Returns the Fastly API token, from the own settings or from Fastly_Cdn.
     *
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
     * Returns the Fastly API base URL.
     *
     * @return string
     */
    public function getFastlyApiBaseUrl(): string
    {
        return $this->blockValue('api_base_url') ?: self::DEFAULT_FASTLY_API;
    }

    /**
     * Returns the name of the Fastly blocklist ACL.
     *
     * @return string Edge ACL whose entries are blocked by the VCL.
     */
    public function getFastlyBlocklistAcl(): string
    {
        return $this->getMitigationSetting('fastly_blocklist_acl') ?: 'magelion_blocklist';
    }

    /**
     * Returns the name of the Fastly block rules dictionary.
     *
     * @return string Edge Dictionary of the other block rules (user agents, fingerprints, paths).
     */
    public function getFastlyRulesDictionary(): string
    {
        return $this->getMitigationSetting('fastly_rules_dictionary') ?: 'magelion_block_rules';
    }

    /**
     * Returns the name of the Fastly allowlist ACL.
     *
     * @return string Edge ACL of addresses that are never blocked.
     */
    public function getFastlyAllowlistAcl(): string
    {
        return $this->getMitigationSetting('fastly_allowlist_acl');
    }

    /**
     * Returns the default block duration in hours (default 24).
     *
     * @return int
     */
    public function getBlockDefaultTtlHours(): int
    {
        return max(1, (int)$this->blockValue('default_ttl_hours') ?: 24);
    }

    /**
     * Returns the maximum block duration in days (default 90).
     *
     * @return int
     */
    public function getBlockMaxTtlDays(): int
    {
        return max(1, (int)$this->blockValue('max_ttl_days') ?: 90);
    }

    /**
     * Returns the addresses of the legacy "Never Block" setting.
     *
     * The setting was replaced by the managed allowlist (its values are migrated when the module is upgraded);
     * a value still set in app/etc/config.php or env.php is honoured, and reported by the doctor.
     *
     * @return string[] Addresses / CIDR ranges that must never be blocked.
     */
    public function getBlockAllowlist(): array
    {
        return $this->cidrMatcher->parseList($this->blockValue('allowlist'));
    }

    /**
     * Returns how many days of orders are checked before blocking an address.
     *
     * @return int Days of orders checked for the address; 0 disables the check.
     */
    public function getRecentOrdersDays(): int
    {
        return max(0, (int)$this->blockValue('recent_orders_days'));
    }

    /**
     * Checks whether automatic blocking is enabled.
     *
     * @return bool
     */
    public function isAutoBlockEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_AUTOBLOCK_PREFIX . 'enabled');
    }

    /**
     * Checks whether automatic blocking runs in live mode.
     *
     * @return bool False = dry run: decisions are recorded ("would block") but nothing is written to Fastly.
     */
    public function isAutoBlockLive(): bool
    {
        return $this->autoBlockValue('mode') === self::AUTOBLOCK_MODE_LIVE;
    }

    /**
     * Returns the minimum alert severity for an automatic block.
     *
     * @return int
     */
    public function getAutoBlockMinSeverity(): int
    {
        return $this->readLevel(self::XML_PATH_AUTOBLOCK_PREFIX . 'min_severity', Severity::CRITICAL);
    }

    /**
     * Returns the minimum AI confidence for an automatic block (0.5-1, default 0.9).
     *
     * @return float Minimum AI confidence in a "malicious" verdict.
     */
    public function getAutoBlockMinConfidence(): float
    {
        $value = $this->autoBlockValue('min_ai_confidence');
        return $value === '' ? 0.9 : min(1.0, max(0.5, (float)$value));
    }

    /**
     * Checks whether an automatic block requires an AI block recommendation.
     *
     * @return bool Whether the AI must also recommend "block" (not just rate it malicious).
     */
    public function isAutoBlockAiRecommendationRequired(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_AUTOBLOCK_PREFIX . 'require_ai_block');
    }

    /**
     * Checks whether probed paths may be blocked automatically.
     *
     * @return bool Automatic blocking of the paths probed by an automatically blockable IP.
     */
    public function isAutoBlockPathsEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_AUTOBLOCK_PREFIX . 'paths');
    }

    /**
     * Checks whether user agents may be blocked automatically.
     *
     * @return bool Automatic blocking of user agents the AI chose to block.
     */
    public function isAutoBlockUserAgentsEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_AUTOBLOCK_PREFIX . 'user_agents');
    }

    /**
     * Returns the maximum number of automatic blocks per hour (default 10).
     *
     * @return int Circuit breaker: automatic blocks per hour (at least 1).
     */
    public function getAutoBlockMaxPerHour(): int
    {
        return max(1, (int)$this->autoBlockValue('max_per_hour') ?: 10);
    }

    /**
     * Returns the escalating automatic block durations in hours.
     *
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
     * Checks whether New Relic NerdGraph verification is enabled.
     *
     * @return bool
     */
    public function isNerdGraphVerificationEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_NERDGRAPH_PREFIX . 'enabled');
    }

    /**
     * Returns the New Relic account ID.
     *
     * @return int
     */
    public function getNerdGraphAccountId(): int
    {
        return (int)$this->nerdGraphValue('account_id');
    }

    /**
     * Returns the decrypted New Relic User API key.
     *
     * @return string Decrypted User API key.
     */
    public function getNerdGraphApiKey(): string
    {
        $stored = $this->nerdGraphValue('api_key');
        return $stored === '' ? '' : trim($this->encryptor->decrypt($stored));
    }

    /**
     * Returns the NerdGraph endpoint URL.
     *
     * @return string GraphQL endpoint of the configured region (or the override for a test double).
     */
    public function getNerdGraphEndpoint(): string
    {
        return $this->nerdGraphValue('endpoint_override')
            ?: self::NERDGRAPH_ENDPOINTS[$this->nerdGraphValue('region')] ?? self::NERDGRAPH_ENDPOINTS['us'];
    }

    /**
     * Returns the verification NRQL query, or the default one if it has no "{ip}".
     *
     * @return string NRQL with a "{ip}" placeholder.
     */
    public function getNerdGraphNrql(): string
    {
        $nrql = $this->nerdGraphValue('nrql');
        return str_contains($nrql, '{ip}') ? $nrql : self::DEFAULT_NERDGRAPH_NRQL;
    }

    /**
     * Returns the minimum requests for a NerdGraph verification (default 50).
     *
     * @return int
     */
    public function getNerdGraphMinRequests(): int
    {
        return max(1, (int)$this->nerdGraphValue('min_requests') ?: 50);
    }

    /**
     * Returns a trimmed setting of the NerdGraph verification group.
     *
     * @param string $field
     * @return string
     */
    private function nerdGraphValue(string $field): string
    {
        return trim((string)$this->scopeConfig->getValue(self::XML_PATH_NERDGRAPH_PREFIX . $field));
    }

    /**
     * Returns a trimmed setting of the automatic block group.
     *
     * @param string $field
     * @return string
     */
    private function autoBlockValue(string $field): string
    {
        return trim((string)$this->scopeConfig->getValue(self::XML_PATH_AUTOBLOCK_PREFIX . $field));
    }

    /**
     * Checks whether the module's own Fastly credentials are used instead of Fastly_Cdn ones.
     *
     * @return bool
     */
    private function usesOwnFastlyCredentials(): bool
    {
        return $this->blockValue('credentials_source') === self::CREDENTIALS_OWN;
    }

    /**
     * Resolves and validates a file setting of the nginx group.
     *
     * @param string $field
     * @param string $default
     * @return string Absolute path; empty if the configured path is not valid.
     */
    private function resolveNginxFile(string $field, string $default): string
    {
        $path = trim((string)$this->scopeConfig->getValue(self::XML_PATH_BLOCK_NGINX_PREFIX . $field)) ?: $default;
        if (!str_ends_with($path, '.conf') || str_contains($path, '..') || str_contains($path, "\0")) {
            return '';
        }
        return str_starts_with($path, '/') ? $path : $this->directoryList->getRoot() . '/' . $path;
    }

    /**
     * Returns a trimmed setting of the block group.
     *
     * @param string $field
     * @return string
     */
    private function blockValue(string $field): string
    {
        return trim((string)$this->scopeConfig->getValue(self::XML_PATH_BLOCK_PREFIX . $field));
    }

    /**
     * Returns a trimmed setting of the Cloudflare block group.
     *
     * @param string $field
     * @return string
     */
    private function cloudflareValue(string $field): string
    {
        return trim((string)$this->scopeConfig->getValue(self::XML_PATH_BLOCK_CLOUDFLARE_PREFIX . $field));
    }

    /**
     * Returns a trimmed setting of the AI group.
     *
     * @param string $field
     * @return string
     */
    private function aiValue(string $field): string
    {
        return trim((string)$this->scopeConfig->getValue(self::XML_PATH_AI_PREFIX . $field));
    }

    /**
     * Reads a severity level setting, falling back to the default when invalid.
     *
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
     * Builds the configuration path of a source field.
     *
     * @param string $sourceCode
     * @param string $field
     * @return string
     */
    private function getSourcePath(string $sourceCode, string $field): string
    {
        return self::XML_PATH_SOURCE_PREFIX . $sourceCode . '/' . $field;
    }
}

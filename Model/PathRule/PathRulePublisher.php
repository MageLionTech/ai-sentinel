<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\PathRule;

use MageLion\AiSentinel\Api\BlockBackendInterface;
use MageLion\AiSentinel\Api\PathRuleBackendInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Audit\AuditLogger;
use MageLion\AiSentinel\Model\Mitigation\Backend\BlockBackendPool;
use MageLion\AiSentinel\Model\Storage\PathRuleStorage;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\FlagManager;
use Psr\Log\LoggerInterface;

/**
 * Publishes the active path rules to the configured block backend, as a whole set:
 * a dynamic VCL snippet (Fastly), an nginx map file (nginx) or one custom WAF rule (Cloudflare).
 * The set carries a fingerprint; the cron republishes it when what is live differs (edited by hand,
 * backend changed, previous publication failed).
 */
class PathRulePublisher
{
    private const FLAG = 'magelion_aisentinel_path_rules_state';

    /**
     * @param Config $config
     * @param PathRuleStorage $storage
     * @param BlockBackendPool $backendPool
     * @param AuditLogger $auditLogger
     * @param FlagManager $flagManager
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly Config $config,
        private readonly PathRuleStorage $storage,
        private readonly BlockBackendPool $backendPool,
        private readonly AuditLogger $auditLogger,
        private readonly FlagManager $flagManager,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Publishes the active rules when what is live differs (or always, when forced).
     *
     * @param bool $force Publish even if the live fingerprint matches.
     * @param string $actor
     * @return array{ok: bool, changed: bool, message: string}
     */
    public function publish(bool $force = false, string $actor = AuditLogger::ACTOR_SYSTEM): array
    {
        $state = $this->getState();
        $backend = $this->getBackend();
        $rules = $this->config->isPathRulesEnabled() ? $this->storage->findActive() : [];
        $exempt = $this->config->isPathRulesAllowlistExempt();
        $hash = $this->computeHash($rules, $exempt);
        $this->clearPrevious($state, $backend);
        if ($backend === null) {
            $message = $this->config->isPathRulesEnabled()
                ? (string)__('The configured block backend cannot apply path rules (or blocking is disabled).')
                : (string)__('Path rules are disabled.');
            $this->saveState(null, null, 0, $this->config->isPathRulesEnabled() ? $message : null);
            return ['ok' => !$this->config->isPathRulesEnabled(), 'changed' => false, 'message' => $message];
        }
        $code = $backend instanceof BlockBackendInterface ? $backend->getCode() : '';
        try {
            $check = $backend->checkPathRules();
            if (!$check['ok']) {
                throw new LocalizedException(__('%1', $check['detail']));
            }
            $live = $check['published_hash'];
            if (!$force && ($live === $hash || ($rules === [] && $live === null))) {
                $this->saveState($code, $live, count($rules), null, $state['published_at'] ?? null);
                return ['ok' => true, 'changed' => false, 'message' => (string)__('The path rules are up to date.')];
            }
            $backend->publishPathRules($rules, $exempt, $hash);
        } catch (LocalizedException $exception) {
            $this->saveState(
                $code,
                $state['hash'] ?? null,
                count($rules),
                $exception->getMessage(),
                $state['published_at'] ?? null
            );
            $this->logger->error('AI Sentinel could not publish the path rules: ' . $exception->getMessage());
            return ['ok' => false, 'changed' => false, 'message' => (string)__(
                'The path rules could not be published (retried by the cron): %1',
                $exception->getMessage()
            )];
        }
        $this->saveState($code, $hash, count($rules), null, gmdate('Y-m-d H:i:s'));
        $this->auditLogger->log(
            'path_rules.published',
            sprintf('%d path rule(s) published to %s by %s', count($rules), $code, $actor),
            AuditLogger::ENTITY_PATH_RULE,
            null,
            ['hash' => $hash, 'rules' => array_map('intval', array_column($rules, 'rule_id'))],
            mb_substr($actor, 0, 128)
        );
        return ['ok' => true, 'changed' => true, 'message' => (string)__(
            '%1 path rule(s) published to %2.',
            count($rules),
            $backend instanceof BlockBackendInterface ? $backend->getLabel() : $code
        )];
    }

    /**
     * Returns the fingerprint of the rules that should be live now.
     *
     * @return string
     */
    public function getDesiredHash(): string
    {
        return $this->computeHash(
            $this->config->isPathRulesEnabled() ? $this->storage->findActive() : [],
            $this->config->isPathRulesAllowlistExempt()
        );
    }

    /**
     * Returns the backend that applies the path rules, when blocking is enabled and it supports them.
     *
     * @return PathRuleBackendInterface|null
     */
    public function getBackend(): ?PathRuleBackendInterface
    {
        if (!$this->config->isBlockEnabled()) {
            return null;
        }
        try {
            $backend = $this->backendPool->getActive();
        } catch (LocalizedException) {
            return null;
        }
        return $backend instanceof PathRuleBackendInterface ? $backend : null;
    }

    /**
     * Returns the last publication state.
     *
     * @return array{backend?: string|null, hash?: string|null, count?: int, error?: string|null,
     *     published_at?: string|null, checked_at?: string}
     */
    public function getState(): array
    {
        $state = $this->flagManager->getFlagData(self::FLAG);
        return is_array($state) ? $state : [];
    }

    /**
     * Fingerprint of a set of rules: changes whenever what the backend applies would change.
     *
     * @param array[] $rules
     * @param bool $exemptAllowlist
     * @return string
     */
    public function computeHash(array $rules, bool $exemptAllowlist): string
    {
        $normalized = array_map(static fn(array $rule): array => [
            (int)$rule['rule_id'],
            (string)$rule['match_type'],
            (string)$rule['pattern'],
            (string)($rule['exclude_pattern'] ?? ''),
            (int)!empty($rule['case_insensitive']),
        ], $rules);
        return substr(hash('sha256', json_encode([$normalized, $exemptAllowlist])), 0, 16);
    }

    /**
     * Removes the rules from the previous backend when the configured one changed.
     *
     * @param array $state
     * @param PathRuleBackendInterface|null $backend
     * @return void
     */
    private function clearPrevious(array $state, ?PathRuleBackendInterface $backend): void
    {
        $previous = (string)($state['backend'] ?? '');
        $current = $backend instanceof BlockBackendInterface ? $backend->getCode() : '';
        if ($previous === '' || $previous === $current || empty($state['count'])) {
            return;
        }
        try {
            $old = $this->backendPool->get($previous);
            if ($old instanceof PathRuleBackendInterface) {
                $old->publishPathRules([], false, $this->computeHash([], false));
            }
        } catch (LocalizedException $exception) {
            $this->logger->warning(sprintf(
                'AI Sentinel could not remove the path rules from %s: %s',
                $previous,
                $exception->getMessage()
            ));
        }
    }

    /**
     * Saves the publication state.
     *
     * @param string|null $backend
     * @param string|null $hash
     * @param int $count
     * @param string|null $error
     * @param string|null $publishedAt
     * @return void
     */
    private function saveState(
        ?string $backend,
        ?string $hash,
        int $count,
        ?string $error,
        ?string $publishedAt = null
    ): void {
        $this->flagManager->saveFlag(self::FLAG, [
            'backend' => $backend,
            'hash' => $hash,
            'count' => $count,
            'error' => $error,
            'published_at' => $publishedAt,
            'checked_at' => gmdate('Y-m-d H:i:s'),
        ]);
    }
}

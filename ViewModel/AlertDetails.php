<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\ViewModel;

use MageLion\AiSentinel\Model\Ai\AiResultPresenter;
use MageLion\AiSentinel\Model\Analysis\AlertPresenter;
use MageLion\AiSentinel\Model\Config\Source\AiVerdict;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Fastly\Preflight;
use MageLion\AiSentinel\Api\Data\SubjectInterface;
use MageLion\AiSentinel\Model\Mitigation\BlockRule;
use MageLion\AiSentinel\Model\Mitigation\BlockSafeguards;
use MageLion\AiSentinel\Model\Mitigation\MitigationAdvisor;
use MageLion\AiSentinel\Model\Storage\MitigationStorage;
use Magento\Framework\AuthorizationInterface;
use Magento\Framework\Exception\LocalizedException;
use MageLion\AiSentinel\Model\Storage\AiAnalysisStorage;
use MageLion\AiSentinel\Model\Storage\AlertStorage;
use MageLion\AiSentinel\Model\Storage\EventStorage;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\UrlInterface;
use Magento\Framework\View\Element\Block\ArgumentInterface;

/**
 * Data for the alert detail page. Everything shown comes from the source (untrusted): the template
 * escapes every value, and this class only ever returns plain strings/arrays for it to escape.
 */
class AlertDetails implements ArgumentInterface
{
    private const MAX_AI_ANALYSES = 10;
    private const MAX_PATH_RULES = 3;

    /**
     * @var string[] Rule keys already offered on this page (the same user agent can come from
     *     several subjects).
     */
    private array $offeredRules = [];

    /**
     * @var array|null Loaded alert row; [] once looked up and not found.
     */
    private ?array $alert = null;

    /**
     * @param RequestInterface $request
     * @param AlertStorage $alertStorage
     * @param EventStorage $eventStorage
     * @param AlertPresenter $presenter
     * @param AiAnalysisStorage $aiAnalysisStorage
     * @param AiResultPresenter $aiResultPresenter
     * @param MitigationAdvisor $mitigationAdvisor
     * @param Config $config
     * @param Preflight $preflight
     * @param MitigationStorage $mitigationStorage
     * @param BlockSafeguards $blockSafeguards
     * @param AuthorizationInterface $authorization
     * @param UrlInterface $urlBuilder
     */
    public function __construct(
        private readonly RequestInterface $request,
        private readonly AlertStorage $alertStorage,
        private readonly EventStorage $eventStorage,
        private readonly AlertPresenter $presenter,
        private readonly AiAnalysisStorage $aiAnalysisStorage,
        private readonly AiResultPresenter $aiResultPresenter,
        private readonly MitigationAdvisor $mitigationAdvisor,
        private readonly Config $config,
        private readonly Preflight $preflight,
        private readonly MitigationStorage $mitigationStorage,
        private readonly BlockSafeguards $blockSafeguards,
        private readonly AuthorizationInterface $authorization,
        private readonly UrlInterface $urlBuilder
    ) {
    }

    /**
     * @return array|null
     */
    public function getAlert(): ?array
    {
        if ($this->alert === null) {
            $this->alert = $this->alertStorage->load((int)$this->request->getParam('id')) ?: [];
        }
        return $this->alert ?: null;
    }

    /**
     * @return array[]
     */
    public function getSubjects(): array
    {
        $alert = $this->getAlert();
        return $alert ? $this->presenter->decorateSubjects($this->alertStorage->getSubjects((int)$alert['alert_id'])) : [];
    }

    /**
     * @return array[] Last AI analysis attempts (official and comparison runs), most recent first,
     *     presented by AiResultPresenter.
     */
    public function getAiAnalyses(): array
    {
        $alert = $this->getAlert();
        if (!$alert) {
            return [];
        }
        $subjects = $this->alertStorage->getSubjects((int)$alert['alert_id']);
        return array_map(
            fn(array $analysis): array => $this->aiResultPresenter->present($analysis, $subjects),
            $this->aiAnalysisStorage->getRecent((int)$alert['alert_id'], self::MAX_AI_ANALYSES)
        );
    }

    /**
     * @return array{platform: string, items: array[]} Mitigation guide of the alert.
     */
    public function getMitigation(): array
    {
        $alert = $this->getAlert();
        return $alert
            ? $this->mitigationAdvisor->advise($alert, $this->alertStorage->getSubjects((int)$alert['alert_id']))
            : ['platform' => '', 'items' => []];
    }

    /**
     * One-click Fastly block panel for a mitigation item. Never calls Fastly: it uses the cached
     * preflight result ("Check Fastly" refreshes it); the block itself always re-checks.
     *
     * @param array $item Mitigation item (with "ip" and "cidr" for IP subjects).
     * @return array|null Null when one-click blocking does not apply (not an IP, not Fastly, disabled).
     */
    public function getBlockPanel(array $item): ?array
    {
        if (empty($item['cidr']) || $this->config->getMitigationPlatform() !== 'fastly' || !$this->config->isFastlyBlockEnabled()) {
            return null;
        }
        $alertId = (int)($this->getAlert()['alert_id'] ?? 0);
        $preflight = $this->preflight->getCached();
        return [
            'cidr' => $item['cidr'],
            'alert_id' => $alertId,
            'active' => $this->mitigationStorage->findActive(MitigationStorage::TARGET_FASTLY_ACL, $item['cidr']),
            'allowed' => $this->authorization->isAllowed('MageLion_AiSentinel::block'),
            'preflight' => $preflight,
            'ready' => (bool)($preflight['ok'] ?? false),
            'refused' => $this->getRefusal((string)$item['ip']),
            'recent_orders' => $this->blockSafeguards->countRecentOrders((string)$item['ip']),
            'recent_orders_days' => $this->config->getRecentOrdersDays(),
            'ttl_options' => $this->getTtlOptions(),
            'default_ttl' => $this->config->getBlockDefaultTtlHours(),
            'apply_url' => $this->urlBuilder->getUrl('magelion_aisentinel/block/apply'),
            'revoke_url' => $this->urlBuilder->getUrl('magelion_aisentinel/block/revoke'),
            'check_url' => $this->urlBuilder->getUrl('magelion_aisentinel/block/check', ['alert_id' => $alertId]),
        ];
    }

    /**
     * One-click rule blocks (bot name, exact user agent, TLS fingerprint, path) for a mitigation item,
     * written to the Fastly rules dictionary. Never calls Fastly (cached preflight).
     *
     * @param array $item Mitigation item.
     * @return array|null Null when rule blocking does not apply; otherwise {ready, allowed, preflight,
     *     candidates, ...}. Each candidate: {kind, kind_label, value, key, warning, active}.
     */
    public function getRulePanel(array $item): ?array
    {
        if ($this->config->getMitigationPlatform() !== 'fastly' || !$this->config->isFastlyBlockEnabled()) {
            return null;
        }
        $candidates = [];
        foreach ($this->collectRuleValues($item) as [$kind, $value]) {
            $candidate = $this->buildRuleCandidate($kind, $value);
            if ($candidate !== null && !in_array($candidate['key'], $this->offeredRules, true)) {
                $this->offeredRules[] = $candidate['key'];
                $candidates[] = $candidate;
            }
        }
        if ($candidates === []) {
            return null;
        }
        $alertId = (int)($this->getAlert()['alert_id'] ?? 0);
        $preflight = $this->preflight->getCached();
        return [
            'candidates' => $candidates,
            'alert_id' => $alertId,
            'allowed' => $this->authorization->isAllowed('MageLion_AiSentinel::block'),
            'preflight' => $preflight,
            'ready' => (bool)($preflight['rules_ok'] ?? false),
            'ttl_options' => $this->getTtlOptions(),
            'default_ttl' => $this->config->getBlockDefaultTtlHours(),
            'apply_url' => $this->urlBuilder->getUrl('magelion_aisentinel/block/apply'),
            'revoke_url' => $this->urlBuilder->getUrl('magelion_aisentinel/block/revoke'),
            'check_url' => $this->urlBuilder->getUrl('magelion_aisentinel/block/check', ['alert_id' => $alertId]),
        ];
    }

    /**
     * @param array $item
     * @return array[] [kind, value] pairs worth offering for this subject.
     */
    private function collectRuleValues(array $item): array
    {
        $values = $this->userAgentRuleValues($item['user_agent'] ?? null);
        if (in_array($item['subject_type'] ?? '', [SubjectInterface::TYPE_JA3, SubjectInterface::TYPE_JA4], true)) {
            $values[] = [$item['subject_type'], (string)$item['subject_value']];
        }
        foreach (array_slice((array)($item['paths'] ?? []), 0, self::MAX_PATH_RULES) as $path) {
            $values[] = [BlockRule::PATH, (string)$path];
        }
        return $values;
    }

    /**
     * @param string|null $userAgent
     * @return array[] [kind, value] pairs: the bot name (if it has a usable one) and the exact value.
     */
    private function userAgentRuleValues(?string $userAgent): array
    {
        if ($userAgent === null) {
            return [];
        }
        $token = BlockRule::suggestToken($userAgent);
        $values = $token === null ? [] : [[BlockRule::USER_AGENT_TOKEN, $token]];
        $values[] = [BlockRule::USER_AGENT, $userAgent];
        return $values;
    }

    /**
     * @param string $kind
     * @param string $value
     * @return array|null Null when the rule could never be applied (malformed, would block everyone...).
     */
    private function buildRuleCandidate(string $kind, string $value): ?array
    {
        try {
            $rule = $this->blockSafeguards->normalizeRule($kind, $value);
        } catch (LocalizedException) {
            return null;
        }
        return $rule + [
            'kind_label' => BlockRule::getLabel($kind),
            'warning' => $this->blockSafeguards->getRuleWarning($rule),
            'active' => $this->mitigationStorage->findActive(MitigationStorage::TARGET_FASTLY_DICT, $rule['key']),
        ];
    }

    /**
     * @param string $ip
     * @return string|null Why the address can never be blocked, if so.
     */
    private function getRefusal(string $ip): ?string
    {
        try {
            $this->blockSafeguards->assertBlockable($ip);
        } catch (LocalizedException $exception) {
            return $exception->getMessage();
        }
        return null;
    }

    /**
     * @return array<int, string> Hours => label, up to the configured maximum.
     */
    private function getTtlOptions(): array
    {
        $options = [
            1 => (string)__('1 hour'),
            24 => (string)__('24 hours'),
            168 => (string)__('7 days'),
            720 => (string)__('30 days'),
            2160 => (string)__('90 days'),
        ];
        $max = $this->config->getBlockMaxTtlDays() * 24;
        $options = array_filter($options, static fn(int $hours): bool => $hours <= $max, ARRAY_FILTER_USE_KEY);
        $default = $this->config->getBlockDefaultTtlHours();
        if (!isset($options[$default]) && $default <= $max) {
            $options[$default] = (string)__('%1 hours', $default);
            ksort($options);
        }
        return $options;
    }

    /**
     * @return array[] Automatic rule block decisions of the alert (paths, user agents): key, status, reason.
     */
    public function getAutoBlockRules(): array
    {
        $rules = json_decode((string)($this->getAlert()['autoblock_rules'] ?? ''), true);
        return is_array($rules) ? array_values($rules) : [];
    }

    /**
     * @param array[] $analyses As returned by getAiAnalyses().
     * @return array[] Subject x analysis verdict matrix.
     */
    public function getAiMatrix(array $analyses): array
    {
        return $this->aiResultPresenter->buildMatrix($analyses);
    }

    /**
     * @param string $action
     * @return string
     */
    public function getAiActionLabel(string $action): string
    {
        return $this->aiResultPresenter->getActionLabel($action);
    }

    /**
     * @param string|null $verdict
     * @return string
     */
    public function getAiVerdictLabel(?string $verdict): string
    {
        return AiVerdict::getLabel($verdict);
    }

    /**
     * @return AlertPresenter Severity labels, base level description and findings of the alert.
     */
    public function getPresenter(): AlertPresenter
    {
        return $this->presenter;
    }

    /**
     * @return string[] One line per notification fact (emailed, digest, closure, pending, errors).
     */
    public function getNotificationStatus(): array
    {
        $alert = $this->getAlert();
        if (!$alert) {
            return [];
        }
        $lines = array_merge($this->describeEmails($alert), $this->describePending($alert));
        return $lines ?: [(string)__('Not notified: its level is configured to be only recorded, or notifications are disabled.')];
    }

    /**
     * @param array $alert
     * @return string[]
     */
    private function describeEmails(array $alert): array
    {
        $lines = [];
        if ($alert['notified_level'] !== null) {
            $lines[] = (string)__(
                'Emailed at level %1 (last email: %2).',
                $this->presenter->getSeverityLabel($alert['notified_level']),
                $this->formatDate($alert['notified_at'])
            );
        }
        if ($alert['closed_notified_at'] !== null) {
            $lines[] = (string)__('Closure emailed: %1.', $this->formatDate($alert['closed_notified_at']));
        }
        return $lines;
    }

    /**
     * @param array $alert
     * @return string[]
     */
    private function describePending(array $alert): array
    {
        $lines = [];
        if ((int)$alert['digest_pending'] === 1) {
            $lines[] = (string)__('Waiting for the next digest.');
        } elseif ($alert['digested_at'] !== null) {
            $lines[] = (string)__('Included in the digest of %1.', $this->formatDate($alert['digested_at']));
        }
        if ((int)$alert['followup_pending'] === 1) {
            $lines[] = (string)__('Analysis and notification pending (attempts: %1).', (int)$alert['followup_attempts']);
        }
        if (!empty($alert['followup_error'])) {
            $lines[] = (string)__('Last error: %1', $alert['followup_error']);
        }
        return $lines;
    }

    /**
     * @return array[]
     */
    public function getEvents(): array
    {
        $alert = $this->getAlert();
        return $alert ? $this->eventStorage->getByAlert((int)$alert['alert_id']) : [];
    }

    /**
     * @param string|null $json
     * @return string Pretty-printed JSON (or the raw text if it is not valid JSON).
     */
    public function prettyJson(?string $json): string
    {
        if ($json === null || $json === '') {
            return '';
        }
        $decoded = json_decode($json, true);
        if ($decoded === null && json_last_error() !== JSON_ERROR_NONE) {
            return $json;
        }
        return (string)json_encode($decoded, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    /**
     * @param string|null $utcDate "Y-m-d H:i:s" UTC as stored.
     * @return string In the admin's timezone.
     */
    public function formatDate(?string $utcDate): string
    {
        return $this->presenter->formatDate($utcDate);
    }

    /**
     * @param string|null $url
     * @return bool Whether it is safe to render as a link (only http/https).
     */
    public function isLinkable(?string $url): bool
    {
        return $url !== null && preg_match('#^https?://#i', $url) === 1;
    }

    /**
     * @return string
     */
    public function getBackUrl(): string
    {
        return $this->urlBuilder->getUrl('magelion_aisentinel/alert/index');
    }
}

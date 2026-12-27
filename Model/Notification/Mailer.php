<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Notification;

use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Ai\AiResultPresenter;
use MageLion\AiSentinel\Model\AutoBlock\AutoBlocker;
use MageLion\AiSentinel\Model\Mitigation\MitigationAdvisor;
use MageLion\AiSentinel\Model\Mitigation\MitigationType;
use MageLion\AiSentinel\Model\Storage\AiAnalysisStorage;
use MageLion\AiSentinel\Model\Analysis\Severity;
use Magento\Backend\Model\UrlInterface as BackendUrlInterface;
use Magento\Framework\App\Area;
use Magento\Framework\App\State;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Mail\Template\TransportBuilder;
use Magento\Framework\Translate\Inline\StateInterface;
use Magento\Store\Model\App\Emulation;
use Magento\Store\Model\Store;

/**
 * Sends the alert and digest emails to the configured recipients. Template variables are plain
 * arrays: the strict email template filter drops objects passed to a {{block}} directive. Links point to the admin (a
 * session is always required to act): an email never carries a URL that does anything by itself.
 */
class Mailer
{
    private const MAX_SUBJECT_TITLE_LENGTH = 90;
    private const MAX_MITIGATION_ITEMS = 3;

    /**
     * @param Config $config
     * @param TransportBuilder $transportBuilder
     * @param StateInterface $inlineTranslation
     * @param BackendUrlInterface $backendUrl
     * @param State $appState
     * @param Emulation $emulation
     * @param AiAnalysisStorage $aiAnalysisStorage
     * @param AiResultPresenter $aiResultPresenter
     * @param MitigationAdvisor $mitigationAdvisor
     */
    public function __construct(
        private readonly Config $config,
        private readonly TransportBuilder $transportBuilder,
        private readonly StateInterface $inlineTranslation,
        private readonly BackendUrlInterface $backendUrl,
        private readonly State $appState,
        private readonly Emulation $emulation,
        private readonly AiAnalysisStorage $aiAnalysisStorage,
        private readonly AiResultPresenter $aiResultPresenter,
        private readonly MitigationAdvisor $mitigationAdvisor
    ) {
    }

    /**
     * Sends the email of one alert in the admin environment.
     *
     * @param array $alert Alert row (already analysed).
     * @param array[] $subjects Subject rows.
     * @param string $kind One of the NotificationKind constants.
     * @return void
     * @throws LocalizedException
     */
    public function sendAlert(array $alert, array $subjects, string $kind): void
    {
        $this->inAdminEnvironment(fn() => $this->doSendAlert($alert, $subjects, $kind));
    }

    /**
     * Sends the digest email of several alerts in the admin environment.
     *
     * @param array[] $alerts Alert rows.
     * @return void
     * @throws LocalizedException
     */
    public function sendDigest(array $alerts): void
    {
        $this->inAdminEnvironment(fn() => $this->doSendDigest($alerts));
    }

    /**
     * Runs the callback as the admin store (locale, translations, design) and, when the caller has
     * no area at all (CLI commands, queue consumers started by hand), in the adminhtml area, which
     * rendering an email template needs. The subject and the links are built in here too, so they
     * are translated like the body.
     *
     * @param callable $callback
     * @return void
     */
    private function inAdminEnvironment(callable $callback): void
    {
        $run = function () use ($callback): void {
            $this->emulation->startEnvironmentEmulation(Store::DEFAULT_STORE_ID, Area::AREA_ADMINHTML, true);
            try {
                $callback();
            } finally {
                $this->emulation->stopEnvironmentEmulation();
            }
        };
        try {
            $this->appState->getAreaCode();
        } catch (LocalizedException) {
            $this->appState->emulateAreaCode(Area::AREA_ADMINHTML, $run);
            return;
        }
        $run();
    }

    /**
     * Builds the alert notification data and sends the email.
     *
     * @param array $alert
     * @param array[] $subjects
     * @param string $kind
     * @return void
     * @throws LocalizedException
     */
    private function doSendAlert(array $alert, array $subjects, string $kind): void
    {
        $alertId = (int)$alert['alert_id'];
        $severity = $alert['severity'] === null ? Severity::INFO : (int)$alert['severity'];
        $title = (string)($alert['title'] ?? $alert['external_id']);
        $notification = [
            'kind' => $kind,
            'headline' => NotificationKind::getHeadline($kind),
            'alert' => $alert,
            'subjects' => $subjects,
            'admin_url' => $this->getAlertUrl($alertId),
            'ai' => $this->getAiSection($alertId, $subjects),
            'mitigation' => $this->getMitigationSection($alert, $subjects),
            'autoblock' => $this->getAutoBlockSection($alert, $subjects),
            'autoblock_enabled' => $this->config->isAutoBlockEnabled(),
        ];
        $blocked = array_filter(
            $notification['autoblock'],
            static fn(array $row): bool => $row['status'] === AutoBlocker::STATUS_BLOCKED
        );
        $this->send($this->config->getAlertTemplate(), [
            'subject_line' => sprintf(
                '[AI Sentinel] %s%s · %s · #%d %s',
                $blocked !== [] ? __('BLOCKED') . ' · ' : '',
                Severity::getLabel($severity),
                NotificationKind::getHeadline($kind),
                $alertId,
                mb_strimwidth($title, 0, self::MAX_SUBJECT_TITLE_LENGTH, '…')
            ),
            'notification' => $notification,
        ]);
    }

    /**
     * Builds the digest notification data and sends the email.
     *
     * @param array[] $alerts
     * @return void
     * @throws LocalizedException
     */
    private function doSendDigest(array $alerts): void
    {
        $rows = [];
        foreach ($alerts as $alert) {
            $rows[] = $alert + ['admin_url' => $this->getAlertUrl((int)$alert['alert_id'])];
        }
        $this->send($this->config->getDigestTemplate(), [
            'subject_line' => (string)__('[AI Sentinel] Digest: %1 alert(s)', count($rows)),
            'notification' => [
                'alerts' => $rows,
                'admin_url' => $this->backendUrl->getUrl('magelion_aisentinel/alert/index', ['_nosecret' => true]),
            ],
        ]);
    }

    /**
     * Sends a template email to the configured recipients.
     *
     * @param string $templateId
     * @param array $vars
     * @return void
     * @throws LocalizedException
     */
    private function send(string $templateId, array $vars): void
    {
        $recipients = $this->config->getNotificationRecipients();
        if ($recipients === []) {
            throw new LocalizedException(__('No notification recipients are configured.'));
        }
        $this->inlineTranslation->suspend();
        try {
            $this->transportBuilder
                ->setTemplateIdentifier($templateId)
                ->setTemplateOptions(['area' => Area::AREA_ADMINHTML, 'store' => Store::DEFAULT_STORE_ID])
                ->setTemplateVars($vars)
                ->setFromByScope($this->config->getNotificationSender(), Store::DEFAULT_STORE_ID)
                ->addTo($recipients);
            $this->transportBuilder->getTransport()->sendMessage();
        } finally {
            $this->inlineTranslation->resume();
        }
    }

    /**
     * Builds the AI section of the alert email.
     *
     * @param int $alertId
     * @param array[] $subjects
     * @return array|null Null when the AI analysis is off; otherwise the latest official attempt,
     *     presented ("available" false when it is not a valid one, with the reason).
     */
    private function getAiSection(int $alertId, array $subjects): ?array
    {
        if (!$this->config->isAiEnabled()) {
            return null;
        }
        // The latest valid official analysis, even if a later attempt failed: better than nothing.
        $valid = $this->aiAnalysisStorage->getLatest($alertId, false, AiAnalysisStorage::STATUS_OK);
        if ($valid === null) {
            return ['available' => false, 'reason' => $this->describeUnavailable($alertId)];
        }
        $presented = $this->aiResultPresenter->present($valid, $subjects);
        foreach ($presented['subjects'] as &$subject) {
            $subject['action_label'] = $this->aiResultPresenter->getActionLabel(
                (string)($subject['recommended_action'] ?? '')
            );
        }
        unset($subject);
        return ['available' => true] + $presented;
    }

    /**
     * Builds the mitigation section of the alert email.
     *
     * @param array $alert
     * @param array[] $subjects
     * @return array{platform: string, items: array[]} Only the subjects that need an action, at most
     *     MAX_MITIGATION_ITEMS (the full guide is in the admin).
     */
    private function getMitigationSection(array $alert, array $subjects): array
    {
        $mitigation = $this->mitigationAdvisor->advise($alert, $subjects);
        $mitigation['items'] = array_slice(array_values(array_filter(
            $mitigation['items'],
            static fn(array $item): bool => in_array($item['type'], MitigationType::ACTIONABLE, true)
        )), 0, self::MAX_MITIGATION_ITEMS);
        return $mitigation;
    }

    /**
     * Builds the automatic blocking section of the alert email.
     *
     * @param array $alert
     * @param array[] $subjects
     * @return array[] Automatic blocking decisions (IPs, then rules): subject, status, reason.
     */
    private function getAutoBlockSection(array $alert, array $subjects): array
    {
        $rows = [];
        foreach ($subjects as $subject) {
            if (!empty($subject['autoblock_status'])) {
                $rows[] = [
                    'subject' => $subject['type'] . ' ' . $subject['value'],
                    'status' => (string)$subject['autoblock_status'],
                    'reason' => (string)$subject['autoblock_reason'],
                ];
            }
        }
        return array_merge($rows, $this->getAutoBlockRuleRows($alert));
    }

    /**
     * Builds the rows of the automatic rule block decisions.
     *
     * @param array $alert
     * @return array[] Automatic rule block decisions (paths, user agents).
     */
    private function getAutoBlockRuleRows(array $alert): array
    {
        $rules = json_decode((string)$alert['autoblock_rules'], true);
        $rows = [];
        foreach (is_array($rules) ? $rules : [] as $decision) {
            $decision = (array)$decision + ['key' => '', 'status' => '', 'reason' => ''];
            $rows[] = [
                'subject' => (string)$decision['key'],
                'status' => (string)$decision['status'],
                'reason' => (string)$decision['reason'],
            ];
        }
        return $rows;
    }

    /**
     * Explains why there is no valid AI analysis to show.
     *
     * @param int $alertId
     * @return string Why there is no valid AI analysis to show.
     */
    private function describeUnavailable(int $alertId): string
    {
        $latest = $this->aiAnalysisStorage->getLatest($alertId, false);
        if ($latest === null) {
            return (string)__('The alert was not sent to the AI (below the minimum severity).');
        }
        return $latest['status'] . ($latest['error_message'] ? ': ' . $latest['error_message'] : '');
    }

    /**
     * Returns the admin URL of the alert view.
     *
     * @param int $alertId
     * @return string
     */
    private function getAlertUrl(int $alertId): string
    {
        return $this->backendUrl->getUrl('magelion_aisentinel/alert/view', ['id' => $alertId, '_nosecret' => true]);
    }
}

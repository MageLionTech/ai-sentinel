<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Doctor\Check;

use MageLion\AiSentinel\Api\EnvironmentCheckInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Doctor\CheckResult;
use MageLion\AiSentinel\Model\Queue\EventConsumer;
use MageLion\AiSentinel\Model\Storage\EventStorage;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\ResourceConnection;

/**
 * Background processing: cron (rescue of pending events, block expiry and reconciliation, digest,
 * cleanup), the queue consumer and events waiting too long.
 */
class ProcessingCheck implements EnvironmentCheckInterface
{
    private const CRON_MAX_AGE_MINUTES = 15;
    private const PENDING_MAX_AGE_MINUTES = 10;

    /**
     * @param Config $config
     * @param ResourceConnection $resource
     * @param DeploymentConfig $deploymentConfig
     */
    public function __construct(
        private readonly Config $config,
        private readonly ResourceConnection $resource,
        private readonly DeploymentConfig $deploymentConfig
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return (string)__('Background processing');
    }

    /**
     * @inheritDoc
     */
    public function run(bool $network): array
    {
        $connection = $this->resource->getConnection();
        $lastRun = $connection->fetchOne(
            $connection->select()
                ->from($this->resource->getTableName('cron_schedule'), ['MAX(finished_at)'])
                ->where('job_code LIKE ?', 'magelion_aisentinel_%')
                ->where('status = ?', 'success')
        );
        $results = [];
        $cronLabel = __('Cron');
        if (!$lastRun) {
            $results[] = $this->cronProblem($cronLabel, __('The module cron jobs have never run.'));
        } else {
            $age = (int)floor((time() - strtotime($lastRun . ' UTC')) / 60);
            $results[] = $age > self::CRON_MAX_AGE_MINUTES
                ? $this->cronProblem($cronLabel, __('Last successful run %1 minutes ago.', $age))
                : CheckResult::ok($cronLabel, __('Last successful run %1 minutes ago.', $age));
        }

        $consumersRunner = $this->deploymentConfig->get('cron_consumers_runner/cron_run', true);
        $allowed = (array)$this->deploymentConfig->get('cron_consumers_runner/consumers', []);
        $consumer = EventConsumer::TOPIC;
        if ($this->config->isImmediateProcessingEnabled()) {
            $results[] = CheckResult::ok(
                __('Queue consumer'),
                __('Events are processed right after their webhook; the queue and the cron are the fallback.')
            );
        } elseif (!$consumersRunner) {
            $results[] = CheckResult::warn(
                __('Queue consumer'),
                __(
                    'The cron does not start consumers: "%1" must run under a process manager (supervisor...).',
                    $consumer
                )
            );
        } elseif ($allowed !== [] && !in_array($consumer, $allowed, true)) {
            $results[] = CheckResult::warn(
                __('Queue consumer'),
                __('"%1" is not in cron_consumers_runner/consumers of env.php.', $consumer),
                __('Add it, or run it under a process manager.')
            );
        } else {
            $results[] = CheckResult::ok(__('Queue consumer'), __('Started by the cron (cron_consumers_runner).'));
        }

        $pending = (int)$connection->fetchOne(
            $connection->select()
                ->from($this->resource->getTableName(EventStorage::TABLE), ['COUNT(*)'])
                ->where('status = ?', EventStorage::STATUS_RECEIVED)
                ->where('received_at < ?', gmdate('Y-m-d H:i:s', time() - self::PENDING_MAX_AGE_MINUTES * 60))
        );
        $results[] = $pending > 0
            ? CheckResult::warn(
                __('Pending events'),
                __(
                    '%1 events received more than %2 minutes ago are still unprocessed.',
                    $pending,
                    self::PENDING_MAX_AGE_MINUTES
                ),
                __('Check the consumer and the cron.')
            )
            : CheckResult::ok(__('Pending events'), __('None waiting.'));
        return $results;
    }

    /**
     * Without cron, blocks never expire: a failure when blocking is on.
     *
     * @param mixed $label
     * @param mixed $detail
     * @return CheckResult
     */
    private function cronProblem(mixed $label, mixed $detail): CheckResult
    {
        $hint = __(
            // phpcs:ignore Generic.Files.LineLength.TooLong
            'Set up the Magento cron (bin/magento cron:install): it expires and reconciles blocks, rescues pending events and sends the digest.'
        );
        return $this->config->isBlockEnabled()
            ? CheckResult::fail($label, __('%1 Blocks will not expire.', $detail), $hint)
            : CheckResult::warn($label, $detail, $hint);
    }
}

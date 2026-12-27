<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Console\Command;

use MageLion\AiSentinel\Api\InboundSourceInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Audit\AuditLogger;
use MageLion\AiSentinel\Model\Ingestion\EventIngestor;
use MageLion\AiSentinel\Model\Processing\EventProcessor;
use MageLion\AiSentinel\Model\Source\Pool;
use Magento\Framework\Console\Cli;
use Magento\Framework\Filesystem\Driver\File;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Throwable;

/**
 * Feeds saved payloads (e.g. copied from a request inspector, or the fixtures in Test/Fixture) through
 * exactly the same ingestion as the webhook, minus the HTTP authentication: the CLI is trusted.
 * Works even while the module is disabled, so payloads can be tested before opening the webhook.
 */
class ReplayCommand extends Command
{
    private const ARG_FILES = 'files';
    private const OPT_SOURCE = 'source';
    private const OPT_SYNC = 'sync';

    /**
     * @param Pool $sourcePool
     * @param EventIngestor $ingestor
     * @param EventProcessor $eventProcessor
     * @param AuditLogger $auditLogger
     * @param Config $config
     * @param File $fileDriver
     * @param string|null $name
     */
    public function __construct(
        private readonly Pool $sourcePool,
        private readonly EventIngestor $ingestor,
        private readonly EventProcessor $eventProcessor,
        private readonly AuditLogger $auditLogger,
        private readonly Config $config,
        private readonly File $fileDriver,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    /**
     * @inheritDoc
     */
    protected function configure(): void
    {
        $this->setName('magelion:aisentinel:replay')
            ->setDescription('Ingests saved webhook payloads (JSON files) as if the source had sent them.')
            ->addArgument(
                self::ARG_FILES,
                InputArgument::REQUIRED | InputArgument::IS_ARRAY,
                'JSON files, processed in the given order'
            )
            ->addOption(self::OPT_SOURCE, null, InputOption::VALUE_REQUIRED, 'Source code', 'newrelic')
            ->addOption(
                self::OPT_SYNC,
                null,
                InputOption::VALUE_NONE,
                'Process each event right away instead of leaving it to the queue consumer'
            );
        parent::configure();
    }

    /**
     * @inheritDoc
     */
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $sourceCode = (string)$input->getOption(self::OPT_SOURCE);
        $source = $this->sourcePool->get($sourceCode);
        if ($source === null) {
            $output->writeln(sprintf(
                '<error>Unknown source "%s". Registered: %s</error>',
                $sourceCode,
                implode(', ', array_keys($this->sourcePool->getAll()))
            ));
            return Cli::RETURN_FAILURE;
        }
        if (!$this->config->isEnabled()) {
            $output->writeln(
                '<comment>Note: the module is disabled, the webhook would answer 403. Replaying anyway.</comment>'
            );
        }

        $sync = (bool)$input->getOption(self::OPT_SYNC);
        $table = new Table($output);
        $table->setHeaders(['File', 'Event', 'Result']);
        $exitCode = Cli::RETURN_SUCCESS;
        foreach ((array)$input->getArgument(self::ARG_FILES) as $file) {
            [$eventId, $result, $ok] = $this->replayFile($source, (string)$file, $sync);
            $table->addRow([$file, $eventId ?? '-', $result]);
            if (!$ok) {
                $exitCode = Cli::RETURN_FAILURE;
            }
        }
        $table->render();
        return $exitCode;
    }

    /**
     * Ingests a stored payload file and optionally processes the resulting event.
     *
     * @param InboundSourceInterface $source
     * @param string $file
     * @param bool $sync
     * @return array{0: int|null, 1: string, 2: bool} Event id, result text, success.
     */
    private function replayFile(InboundSourceInterface $source, string $file, bool $sync): array
    {
        try {
            if (!$this->fileDriver->isFile($file) || !$this->fileDriver->isReadable($file)) {
                return [null, 'not readable', false];
            }
            $body = $this->fileDriver->fileGetContents($file);
            $result = $this->ingestor->ingest($source, $body, null, 'cli:magelion:aisentinel:replay', false);
        } catch (Throwable $exception) {
            return [null, 'refused: ' . $exception->getMessage(), false];
        }

        $eventId = $result['event_id'];
        $this->auditLogger->log(
            'event.replayed',
            sprintf('Payload replayed from CLI: %s', $file),
            AuditLogger::ENTITY_EVENT,
            $eventId,
            ['duplicate' => $result['duplicate']],
            AuditLogger::ACTOR_CLI
        );
        if ($result['duplicate']) {
            return [$eventId, 'duplicate (already received)', true];
        }
        if (!$sync) {
            return [$eventId, 'stored, queued', true];
        }
        $outcome = $this->eventProcessor->process($eventId);
        return [$eventId, 'stored, outcome: ' . ($outcome ?? 'not processed, see the event grid'), $outcome !== null];
    }
}

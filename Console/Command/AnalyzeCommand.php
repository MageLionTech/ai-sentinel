<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Console\Command;

use MageLion\AiSentinel\Model\Analysis\AlertAnalyzer;
use MageLion\AiSentinel\Model\Analysis\Severity;
use MageLion\AiSentinel\Model\Storage\AlertStorage;
use Magento\Framework\Console\Cli;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Recomputes the severity of stored alerts, e.g. after changing the rules or the levels. Only
 * analyses: it never sends emails, so re-analysing old alerts cannot flood the recipients.
 */
class AnalyzeCommand extends Command
{
    private const ARG_IDS = 'alert_ids';
    private const OPT_ALL = 'all';
    private const BATCH_SIZE = 200;

    /**
     * @param AlertAnalyzer $analyzer
     * @param AlertStorage $alertStorage
     * @param string|null $name
     */
    public function __construct(
        private readonly AlertAnalyzer $analyzer,
        private readonly AlertStorage $alertStorage,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    /**
     * @inheritDoc
     */
    protected function configure(): void
    {
        $this->setName('magelion:aisentinel:analyze')
            ->setDescription('Recomputes the severity of stored alerts with the current rules (never sends emails).')
            ->addArgument(self::ARG_IDS, InputArgument::IS_ARRAY, 'Alert ids')
            ->addOption(self::OPT_ALL, null, InputOption::VALUE_NONE, 'Analyse every stored alert');
        parent::configure();
    }

    /**
     * @inheritDoc
     */
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $ids = array_map('intval', (array)$input->getArgument(self::ARG_IDS));
        $all = (bool)$input->getOption(self::OPT_ALL);
        if ($ids === [] && !$all) {
            $output->writeln('<error>Pass alert ids or --all.</error>');
            return Cli::RETURN_FAILURE;
        }

        $table = new Table($output);
        $table->setHeaders(['Alert', 'Before', 'After', 'Findings']);
        $count = 0;
        foreach ($this->iterateIds($ids, $all) as $alertId) {
            $result = $this->analyzer->analyze($alertId);
            if ($result === null) {
                $table->addRow([$alertId, '-', 'not found', '-']);
                continue;
            }
            $count++;
            $table->addRow([
                $alertId,
                $result['previous'] === null ? '-' : Severity::getCode($result['previous']),
                Severity::getCode($result['severity']),
                $result['findings'],
            ]);
        }
        $table->render();
        $output->writeln(sprintf('<info>%d alert(s) analysed.</info>', $count));
        return Cli::RETURN_SUCCESS;
    }

    /**
     * Yields the given alert ids, or every stored alert id in batches when all is set.
     *
     * @param int[] $ids
     * @param bool $all
     * @return iterable<int>
     */
    private function iterateIds(array $ids, bool $all): iterable
    {
        if (!$all) {
            yield from $ids;
            return;
        }
        $lastId = 0;
        do {
            $batch = $this->alertStorage->findIdsAfter($lastId, self::BATCH_SIZE);
            yield from $batch;
            $lastId = $batch === [] ? $lastId : (int)end($batch);
        } while (count($batch) === self::BATCH_SIZE);
    }
}

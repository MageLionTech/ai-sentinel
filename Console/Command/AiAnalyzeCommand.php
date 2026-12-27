<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Console\Command;

use MageLion\AiSentinel\Model\Ai\AiAnalyzer;
use Magento\Framework\Console\Cli;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Runs the AI analysis of one or more alerts now, optionally with other models to compare them
 * (comparison runs are stored next to the official ones and never become the alert verdict), or
 * shows the exact prompt. Never sends emails.
 */
class AiAnalyzeCommand extends Command
{
    private const ARG_ALERT_IDS = 'alert_ids';
    private const OPT_MODEL = 'model';
    private const OPT_IGNORE_BUDGET = 'ignore-budget';
    private const OPT_SHOW_PROMPT = 'show-prompt';
    private const OPT_DETAILS = 'details';

    /**
     * @param AiAnalyzer $aiAnalyzer
     * @param string|null $name
     */
    public function __construct(
        private readonly AiAnalyzer $aiAnalyzer,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    /**
     * @inheritDoc
     */
    protected function configure(): void
    {
        $this->setName('magelion:aisentinel:ai-analyze')
            ->setDescription(
                'Asks the AI for a verdict on alerts now (shadow mode), optionally with other models to compare.'
            )
            ->addArgument(self::ARG_ALERT_IDS, InputArgument::REQUIRED | InputArgument::IS_ARRAY, 'Alert ids')
            ->addOption(
                self::OPT_MODEL,
                'm',
                InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY,
                'Model(s) to use (repeat the option or separate with commas). Default: the configured model. '
                . 'Another model is stored as a comparison run.'
            )
            ->addOption(self::OPT_IGNORE_BUDGET, null, InputOption::VALUE_NONE, 'Do not apply the hourly budget')
            ->addOption(self::OPT_DETAILS, null, InputOption::VALUE_NONE, 'Print the full result of each analysis')
            ->addOption(self::OPT_SHOW_PROMPT, null, InputOption::VALUE_NONE, 'Only print the prompt; call nothing');
        parent::configure();
    }

    /**
     * @inheritDoc
     */
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $alertIds = array_values(array_unique(array_filter(
            array_map('intval', (array)$input->getArgument(self::ARG_ALERT_IDS))
        )));
        if ($input->getOption(self::OPT_SHOW_PROMPT)) {
            return $this->showPrompt($alertIds, $output);
        }
        $models = $this->parseModels((array)$input->getOption(self::OPT_MODEL));
        $ignoreBudget = (bool)$input->getOption(self::OPT_IGNORE_BUDGET);

        $table = new Table($output);
        $table->setHeaders(['Alert', 'Model', 'Type', 'Status', 'Verdict', 'Tokens in/out', 'Latency']);
        $failures = 0;
        foreach ($alertIds as $alertId) {
            foreach ($models as $model) {
                $result = $this->aiAnalyzer->analyze($alertId, true, $model, $ignoreBudget);
                $failures += (int)($result === null || $result['status'] !== 'ok');
                $table->addRow($this->describe($alertId, $model, $result));
                if ($result !== null && $input->getOption(self::OPT_DETAILS)) {
                    $this->printDetails($result, $output);
                }
            }
        }
        $table->render();
        if ($failures > 0) {
            $output->writeln(sprintf(
                '<comment>%d analysis(es) not OK. "not done" means the AI is disabled or the alert does not exist'
                . ' or is not analysed by the rules yet.</comment>',
                $failures
            ));
        }
        return $failures === 0 ? Cli::RETURN_SUCCESS : Cli::RETURN_FAILURE;
    }

    /**
     * Collects the unique model names from the comma-separated options.
     *
     * @param string[] $options
     * @return array<int, string|null> Null means "the configured model".
     */
    private function parseModels(array $options): array
    {
        $models = [];
        foreach ($options as $option) {
            foreach (explode(',', (string)$option) as $model) {
                if (trim($model) !== '') {
                    $models[trim($model)] = trim($model);
                }
            }
        }
        return $models === [] ? [null] : array_values($models);
    }

    /**
     * Builds the table row summarising one analysis result.
     *
     * @param int $alertId
     * @param string|null $model
     * @param array|null $result
     * @return array
     */
    private function describe(int $alertId, ?string $model, ?array $result): array
    {
        if ($result === null) {
            return [$alertId, $model ?? '(configured)', '-', 'not done', '-', '-', '-'];
        }
        $result += ['verdict' => null, 'input_tokens' => 0, 'output_tokens' => 0, 'latency_ms' => 0];
        return [
            $alertId,
            $result['model'],
            empty($result['is_comparison']) ? 'official' : 'comparison',
            $result['status'] . (empty($result['error_message']) ? '' : ' *'),
            $result['verdict'] === null ? '-' : sprintf('%s (%s)', $result['verdict'], $result['confidence']),
            sprintf('%d / %d', $result['input_tokens'], $result['output_tokens']),
            sprintf('%d ms', $result['latency_ms']),
        ];
    }

    /**
     * Prints the error and the pretty-printed result of an analysis.
     *
     * @param array $result
     * @param OutputInterface $output
     * @return void
     */
    private function printDetails(array $result, OutputInterface $output): void
    {
        $output->writeln(sprintf('<info>--- Alert %d, %s ---</info>', $result['alert_id'], $result['model']));
        if (!empty($result['error_message'])) {
            $output->writeln('<comment>' . $result['error_message'] . '</comment>');
        }
        if (!empty($result['result'])) {
            $output->writeln((string)json_encode(
                json_decode($result['result'], true),
                JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
            ));
        }
    }

    /**
     * Prints the system and user prompts that would be sent for each alert.
     *
     * @param int[] $alertIds
     * @param OutputInterface $output
     * @return int
     */
    private function showPrompt(array $alertIds, OutputInterface $output): int
    {
        foreach ($alertIds as $alertId) {
            $prompt = $this->aiAnalyzer->preview($alertId);
            if ($prompt === null) {
                $output->writeln(sprintf('<error>Alert %d not found.</error>', $alertId));
                return Cli::RETURN_FAILURE;
            }
            $output->writeln([
                sprintf('<info>=== Alert %d: system ===</info>', $alertId),
                $prompt['system'],
                '',
                sprintf('<info>=== Alert %d: user ===</info>', $alertId),
                $prompt['user'],
                '',
            ]);
        }
        return Cli::RETURN_SUCCESS;
    }
}

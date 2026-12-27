<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Console\Command;

use MageLion\AiSentinel\Model\Doctor\CheckPool;
use MageLion\AiSentinel\Model\Doctor\CheckResult;
use Magento\Framework\Console\Cli;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Throwable;

/**
 * Reports, without changing anything, what the environment offers the module and what is missing:
 * platform, sources, AI, edge platform and block backend, automatic blocking, cron and notifications.
 * Exits with failure when any check fails.
 */
class DoctorCommand extends Command
{
    private const OPTION_FORMAT = 'format';
    private const OPTION_OFFLINE = 'offline';
    private const TAGS = [
        CheckResult::OK => '<info>OK</info>         ',
        CheckResult::INFO => 'INFO       ',
        CheckResult::WARN => '<comment>WARN</comment>       ',
        CheckResult::FAIL => '<error>FAIL</error>       ',
        CheckResult::UNSUPPORTED => '<comment>UNSUPPORTED</comment>',
    ];

    /**
     * @param CheckPool $checkPool
     * @param string|null $name
     */
    public function __construct(private readonly CheckPool $checkPool, ?string $name = null)
    {
        parent::__construct($name);
    }

    /**
     * @inheritDoc
     */
    protected function configure(): void
    {
        $this->setName('magelion:aisentinel:doctor')
            ->setDescription(
                'Checks the environment (platform, sources, AI, block backend, automatic blocking, cron, email)'
                . ' and reports what works and what is missing (changes nothing).'
            )
            ->addOption(self::OPTION_FORMAT, null, InputOption::VALUE_REQUIRED, 'Output format: text or json.', 'text')
            ->addOption(
                self::OPTION_OFFLINE,
                null,
                InputOption::VALUE_NONE,
                'Do not call external services (AI provider, CDN API...).'
            );
        parent::configure();
    }

    /**
     * @inheritDoc
     */
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $network = !$input->getOption(self::OPTION_OFFLINE);
        $sections = [];
        $summary = array_fill_keys(array_keys(self::TAGS), 0);
        foreach ($this->checkPool->getAll() as $code => $check) {
            try {
                $results = $check->run($network);
            } catch (Throwable $exception) {
                $results = [CheckResult::fail(__('Check'), __('The check failed: %1', $exception->getMessage()))];
            }
            foreach ($results as $result) {
                $summary[$result->status] = ($summary[$result->status] ?? 0) + 1;
            }
            $sections[] = ['code' => $code, 'label' => $check->getLabel(), 'results' => $results];
        }

        if ($input->getOption(self::OPTION_FORMAT) === 'json') {
            $output->writeln((string)json_encode([
                'summary' => $summary,
                'sections' => array_map(static fn(array $section): array => [
                    'code' => $section['code'],
                    'label' => $section['label'],
                    'results' => array_map(
                        static fn(CheckResult $result): array => $result->toArray(),
                        $section['results']
                    ),
                ], $sections),
            ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        } else {
            foreach ($sections as $section) {
                $output->writeln(sprintf('<options=bold>== %s</>', $section['label']));
                foreach ($section['results'] as $result) {
                    $output->writeln(sprintf(
                        '%s %s: %s',
                        self::TAGS[$result->status] ?? $result->status,
                        $result->label,
                        $result->detail
                    ));
                    if ($result->hint !== ''
                        && in_array(
                            $result->status,
                            [CheckResult::WARN, CheckResult::FAIL, CheckResult::UNSUPPORTED],
                            true
                        )
                    ) {
                        $output->writeln('            -> ' . $result->hint);
                    }
                }
                $output->writeln('');
            }
            $output->writeln(implode(', ', array_map(
                static fn(string $status, int $count): string => sprintf('%s: %d', strtoupper($status), $count),
                array_keys($summary),
                $summary
            )));
        }
        return $summary[CheckResult::FAIL] > 0 ? Cli::RETURN_FAILURE : Cli::RETURN_SUCCESS;
    }
}

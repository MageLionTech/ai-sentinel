<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Console\Command;

use MageLion\AiSentinel\Model\PathRule\PathRulePublisher;
use MageLion\AiSentinel\Model\PathRule\PathRuleValidator;
use MageLion\AiSentinel\Model\Storage\PathRuleStorage;
use Magento\Framework\Console\Cli;
use Magento\Framework\Exception\LocalizedException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Manages the path rules: list, add, delete, enable, disable, publish, test.
 */
class PathRulesCommand extends Command
{
    private const ARG_ACTION = 'action';
    private const ARG_VALUE = 'value';

    /**
     * @param PathRuleStorage $storage
     * @param PathRuleValidator $validator
     * @param PathRulePublisher $publisher
     * @param string|null $name
     */
    public function __construct(
        private readonly PathRuleStorage $storage,
        private readonly PathRuleValidator $validator,
        private readonly PathRulePublisher $publisher,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    /**
     * @inheritDoc
     */
    protected function configure(): void
    {
        $this->setName('magelion:aisentinel:path-rules')
            ->setDescription(
                'Manages the path rules: list, add <pattern> --name= [--type=exact|prefix|regex] [--except=]'
                . ' [--case-sensitive] [--everyone] [--inactive], delete|enable|disable <id>, publish, test <path>.'
            )
            ->addArgument(
                self::ARG_ACTION,
                InputArgument::OPTIONAL,
                'list, add, delete, enable, disable, publish or test',
                'list'
            )
            ->addArgument(self::ARG_VALUE, InputArgument::OPTIONAL, 'Pattern (add), rule id or path (test)')
            ->addOption('name', null, InputOption::VALUE_REQUIRED, 'Rule name (add)')
            ->addOption(
                'type',
                null,
                InputOption::VALUE_REQUIRED,
                'exact, prefix or regex (add)',
                PathRuleStorage::MATCH_PREFIX
            )
            ->addOption('except', null, InputOption::VALUE_REQUIRED, 'Regular expression of paths never blocked (add)')
            ->addOption('case-sensitive', null, InputOption::VALUE_NONE, 'Do not ignore case (add)')
            ->addOption(
                'everyone',
                null,
                InputOption::VALUE_NONE,
                'Block allowlisted addresses too (add; by default the allowlist skips the rule)'
            )
            ->addOption('inactive', null, InputOption::VALUE_NONE, 'Save the rule disabled (add)')
            ->addOption('comment', null, InputOption::VALUE_REQUIRED, 'Comment (add)');
        parent::configure();
    }

    /**
     * @inheritDoc
     */
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $value = (string)$input->getArgument(self::ARG_VALUE);
        try {
            switch ((string)$input->getArgument(self::ARG_ACTION)) {
                case 'list':
                    $this->list($output);
                    return Cli::RETURN_SUCCESS;
                case 'test':
                    return $this->test($value, $output);
                case 'publish':
                    return $this->publish($output, true);
                case 'add':
                    $rule = $this->validator->validate([
                        'name' => (string)$input->getOption('name') ?: $value,
                        'match_type' => (string)$input->getOption('type'),
                        'pattern' => $value,
                        'exclude_pattern' => (string)$input->getOption('except'),
                        'case_insensitive' => $input->getOption('case-sensitive') ? 0 : 1,
                    ], $this->publisher->getBackend());
                    $ruleId = $this->storage->save([
                        'name' => mb_substr($rule['name'], 0, 255),
                        'match_type' => $rule['match_type'],
                        'pattern' => $rule['pattern'],
                        'exclude_pattern' => $rule['exclude_pattern'],
                        'case_insensitive' => $rule['case_insensitive'],
                        'allowlist_exempt' => $input->getOption('everyone') ? 0 : 1,
                        'is_active' => $input->getOption('inactive') ? 0 : 1,
                        'comment' => $input->getOption('comment'),
                        'updated_by' => 'cli',
                    ]);
                    $output->writeln(sprintf('<info>Path rule #%d saved.</info>', $ruleId));
                    return $this->publish($output, false);
                case 'delete':
                case 'enable':
                case 'disable':
                    $action = (string)$input->getArgument(self::ARG_ACTION);
                    if ($this->storage->load((int)$value) === null) {
                        $output->writeln(sprintf('<error>Path rule #%d does not exist.</error>', (int)$value));
                        return Cli::RETURN_FAILURE;
                    }
                    $action === 'delete'
                        ? $this->storage->delete((int)$value)
                        : $this->storage->save([
                            'rule_id' => (int)$value,
                            'is_active' => $action === 'enable' ? 1 : 0,
                            'updated_by' => 'cli',
                        ]);
                    $output->writeln(
                        sprintf('<info>Path rule #%d: %s.</info>', (int)$value, rtrim($action, 'e') . 'ed')
                    );
                    return $this->publish($output, false);
                default:
                    $output->writeln('<error>Unknown action.</error>');
                    return Cli::RETURN_FAILURE;
            }
        } catch (LocalizedException $exception) {
            $output->writeln('<error>' . $exception->getMessage() . '</error>');
            return Cli::RETURN_FAILURE;
        }
    }

    /**
     * Publishes the rules and prints the result.
     *
     * @param OutputInterface $output
     * @param bool $force
     * @return int
     */
    private function publish(OutputInterface $output, bool $force): int
    {
        $result = $this->publisher->publish($force, 'cli');
        $output->writeln(
            $result['ok']
                ? '<info>' . $result['message'] . '</info>'
                : '<error>' . $result['message'] . '</error>'
        );
        return $result['ok'] ? Cli::RETURN_SUCCESS : Cli::RETURN_FAILURE;
    }

    /**
     * Prints which active rules block a path.
     *
     * @param string $path
     * @param OutputInterface $output
     * @return int
     */
    private function test(string $path, OutputInterface $output): int
    {
        $path = $this->extractPath($path);
        $matched = array_filter(
            $this->storage->findActive(),
            fn(array $rule): bool => $this->validator->matches($rule, $path)
        );
        foreach ($matched as $rule) {
            $output->writeln(sprintf(
                '<comment>Blocked</comment> by #%d %s (%s %s) for %s',
                $rule['rule_id'],
                $rule['name'],
                $rule['match_type'],
                $rule['pattern'],
                $rule['allowlist_exempt'] ? 'everyone except the allowlist' : 'everyone'
            ));
        }
        if ($matched === []) {
            $output->writeln(sprintf('<info>%s is not blocked by any active rule.</info>', $path));
        }
        return Cli::RETURN_SUCCESS;
    }

    /**
     * Returns the path part of a path or URL, without the scheme, host, query string or fragment.
     *
     * @param string $value
     * @return string
     */
    private function extractPath(string $value): string
    {
        $path = (string)preg_replace('#^[a-z][a-z0-9+.-]*://[^/?\#]*#i', '', $value);
        $path = (string)preg_replace('/[?\#].*$/s', '', $path);
        return $path !== '' ? $path : '/';
    }

    /**
     * Prints the rules and the publication state.
     *
     * @param OutputInterface $output
     * @return void
     */
    private function list(OutputInterface $output): void
    {
        $table = new Table($output);
        $table->setHeaders(['ID', 'Name', 'Match', 'Pattern', 'Except', 'Ignore case', 'Blocks', 'Active']);
        foreach ($this->storage->findAll() as $rule) {
            $table->addRow([
                $rule['rule_id'],
                $rule['name'],
                $rule['match_type'],
                $rule['pattern'],
                $rule['exclude_pattern'] ?? '',
                $rule['case_insensitive'] ? 'yes' : 'no',
                $rule['allowlist_exempt'] ? 'all but allowlist' : 'everyone',
                $rule['is_active'] ? 'yes' : 'no',
            ]);
        }
        $table->render();
        $state = $this->publisher->getState();
        $output->writeln(sprintf(
            'Published to %s: %s rule(s), fingerprint %s, at %s UTC%s',
            $state['backend'] ?? '-',
            $state['count'] ?? 0,
            $state['hash'] ?? '-',
            $state['published_at'] ?? '-',
            empty($state['error']) ? '.' : '. Last error: ' . $state['error']
        ));
    }
}

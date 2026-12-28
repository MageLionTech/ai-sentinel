<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Console\Command;

use MageLion\AiSentinel\Model\Allowlist\AllowlistManager;
use MageLion\AiSentinel\Model\Storage\AllowlistStorage;
use Magento\Framework\Console\Cli;
use Magento\Framework\Exception\LocalizedException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Manages the allowlist: list, add, remove, sync.
 */
class AllowlistCommand extends Command
{
    private const ARG_ACTION = 'action';
    private const ARG_VALUE = 'value';
    private const OPT_COMMENT = 'comment';
    private const OPT_DAYS = 'days';

    /**
     * @param AllowlistManager $allowlistManager
     * @param AllowlistStorage $storage
     * @param string|null $name
     */
    public function __construct(
        private readonly AllowlistManager $allowlistManager,
        private readonly AllowlistStorage $storage,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    /**
     * @inheritDoc
     */
    protected function configure(): void
    {
        $this->setName('magelion:aisentinel:allowlist')
            ->setDescription(
                'Manages the addresses that are never blocked: list, add <ip|cidr>, remove <id|ip|cidr>, sync'
                . ' (publishes them to the block backend).'
            )
            ->addArgument(self::ARG_ACTION, InputArgument::OPTIONAL, 'list, add, remove or sync', 'list')
            ->addArgument(self::ARG_VALUE, InputArgument::OPTIONAL, 'IP or CIDR (add); id, IP or CIDR (remove)')
            ->addOption(self::OPT_COMMENT, null, InputOption::VALUE_REQUIRED, 'Why it is allowed (add)', '')
            ->addOption(self::OPT_DAYS, null, InputOption::VALUE_REQUIRED, 'Expires after these days (add)');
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
                case 'add':
                    $days = $input->getOption(self::OPT_DAYS);
                    $result = $this->allowlistManager->add(
                        $value,
                        (string)$input->getOption(self::OPT_COMMENT),
                        $days === null ? null : (int)$days,
                        null,
                        'cli'
                    );
                    $output->writeln(sprintf(
                        '<info>#%d %s is in the allowlist.</info>',
                        $result['entry']['allowlist_id'],
                        $result['entry']['cidr']
                    ));
                    if ($result['unblocked'] !== []) {
                        $output->writeln('Blocks removed: ' . implode(', ', $result['unblocked']));
                    }
                    $output->writeln($result['message']);
                    return $result['entry']['sync_status'] === AllowlistStorage::SYNC_FAILED
                        ? Cli::RETURN_FAILURE
                        : Cli::RETURN_SUCCESS;
                case 'remove':
                    $entry = ctype_digit($value)
                        ? $this->storage->load((int)$value)
                        : $this->storage->findByCidr($this->allowlistManager->normalize($value));
                    if ($entry === null) {
                        $output->writeln(sprintf('<error>"%s" is not in the allowlist.</error>', $value));
                        return Cli::RETURN_FAILURE;
                    }
                    $this->allowlistManager->remove((int)$entry['allowlist_id'], 'cli');
                    $output->writeln(sprintf('<info>%s removed from the allowlist.</info>', $entry['cidr']));
                    return Cli::RETURN_SUCCESS;
                case 'sync':
                    $status = $this->allowlistManager->getStatus(true);
                    $output->writeln(sprintf('%s: %s', $status['backend'], $status['detail']));
                    $expired = $this->allowlistManager->expireDue();
                    $summary = $this->allowlistManager->sync();
                    $output->writeln(sprintf(
                        '%d expired, %d published, %d leftover entries removed, %d failed, %d only in the module.',
                        $expired,
                        $summary['added'],
                        $summary['removed'],
                        $summary['failed'],
                        $summary['local']
                    ));
                    return $summary['failed'] > 0 ? Cli::RETURN_FAILURE : Cli::RETURN_SUCCESS;
                default:
                    $output->writeln('<error>Unknown action: use list, add, remove or sync.</error>');
                    return Cli::RETURN_FAILURE;
            }
        } catch (LocalizedException $exception) {
            $output->writeln('<error>' . $exception->getMessage() . '</error>');
            return Cli::RETURN_FAILURE;
        }
    }

    /**
     * Prints the entries.
     *
     * @param OutputInterface $output
     * @return void
     */
    private function list(OutputInterface $output): void
    {
        $table = new Table($output);
        $table->setHeaders(['ID', 'Address', 'Comment', 'Published', 'Backend', 'Expires (UTC)', 'Added by', 'Error']);
        foreach ($this->storage->findAllCurrent() as $entry) {
            $table->addRow([
                $entry['allowlist_id'],
                $entry['cidr'],
                $entry['comment'],
                $entry['sync_status'],
                $entry['backend'] ?? '-',
                $entry['expires_at'] ?? 'never',
                $entry['created_by'],
                mb_strimwidth((string)$entry['sync_error'], 0, 60, '...'),
            ]);
        }
        $table->render();
        $status = $this->allowlistManager->getStatus();
        $output->writeln($status['detail']);
    }
}

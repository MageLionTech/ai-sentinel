<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Console\Command;

use MageLion\AiSentinel\Exception\BlockConfirmationRequiredException;
use MageLion\AiSentinel\Model\Mitigation\BlockManager;
use Magento\Framework\Console\Cli;
use Magento\Framework\Exception\LocalizedException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Blocks an address (--rule: a bot name, user agent, TLS fingerprint or path) in the configured block
 * backend (Fastly, nginx, Cloudflare...), with the same checks and record as the admin button, or removes
 * a block.
 * Meant for operators and for the first real test on staging (192.0.2.10, a documentation address).
 */
class BlockCommand extends Command
{
    private const ARG_ADDRESS = 'address';
    private const OPT_TTL = 'ttl';
    private const OPT_REASON = 'reason';
    private const OPT_ALERT = 'alert';
    private const OPT_CONFIRM = 'confirm';
    private const OPT_UNBLOCK = 'unblock';
    private const OPT_RULE = 'rule';

    /**
     * @param BlockManager $blockManager
     * @param string|null $name
     */
    public function __construct(private readonly BlockManager $blockManager, ?string $name = null)
    {
        parent::__construct($name);
    }

    /**
     * @inheritDoc
     */
    protected function configure(): void
    {
        $this->setName('magelion:aisentinel:block')
            ->setDescription(
                'Blocks an IP (or --rule=uatoken:<bot>|ua:<user agent>|ja3:|ja4:|path:<path>) in the block backend'
                . ' with a TTL, or removes a block (--unblock=<id>).'
            )
            ->addArgument(self::ARG_ADDRESS, InputArgument::OPTIONAL, 'IP address (or IPv6 /64) to block')
            ->addOption(self::OPT_TTL, null, InputOption::VALUE_REQUIRED, 'Hours', '24')
            ->addOption(self::OPT_REASON, null, InputOption::VALUE_REQUIRED, 'Reason', '')
            ->addOption(self::OPT_ALERT, null, InputOption::VALUE_REQUIRED, 'Related alert id')
            ->addOption(
                self::OPT_CONFIRM,
                null,
                InputOption::VALUE_NONE,
                'Block even if the address placed recent orders'
            )
            ->addOption(self::OPT_UNBLOCK, null, InputOption::VALUE_REQUIRED, 'Id of the block to remove')
            ->addOption(
                self::OPT_RULE,
                null,
                InputOption::VALUE_REQUIRED,
                'Rule instead of an address, "<kind>:<value>" (kinds: uatoken, ua, ja3, ja4, path)'
            );
        parent::configure();
    }

    /**
     * @inheritDoc
     */
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            if ($input->getOption(self::OPT_UNBLOCK) !== null) {
                $block = $this->blockManager->unblock((int)$input->getOption(self::OPT_UNBLOCK), 'cli');
                $output->writeln(sprintf(
                    '<info>Block #%d (%s) removed.</info>',
                    $block['mitigation_id'],
                    $block['value']
                ));
                return Cli::RETURN_SUCCESS;
            }
            $block = $this->applyBlock($input);
            if ($block === null) {
                $output->writeln(
                    '<error>Pass an address to block, --rule=<kind>:<value>, or --unblock=<block id>.</error>'
                );
                return Cli::RETURN_FAILURE;
            }
        } catch (BlockConfirmationRequiredException $exception) {
            $output->writeln('<comment>' . $exception->getMessage() . ' (use --confirm)</comment>');
            return Cli::RETURN_FAILURE;
        } catch (LocalizedException $exception) {
            $output->writeln('<error>' . $exception->getMessage() . '</error>');
            return Cli::RETURN_FAILURE;
        }
        $output->writeln(sprintf(
            '<info>Block #%d: %s %s until %s UTC (%s: %s).</info>',
            $block['mitigation_id'],
            $block['value'],
            $block['status'],
            $block['expires_at'],
            $block['target'],
            $block['entry_id'] ?? '-'
        ));
        return Cli::RETURN_SUCCESS;
    }

    /**
     * Blocks the address or rule given on the command line.
     *
     * @param InputInterface $input
     * @return array|null Null when nothing to block was given.
     * @throws LocalizedException
     */
    private function applyBlock(InputInterface $input): ?array
    {
        $alertId = $input->getOption(self::OPT_ALERT);
        $arguments = [
            (int)$input->getOption(self::OPT_TTL),
            $alertId === null ? null : (int)$alertId,
            (string)$input->getOption(self::OPT_REASON),
            'cli',
            (bool)$input->getOption(self::OPT_CONFIRM),
        ];
        $rule = (string)$input->getOption(self::OPT_RULE);
        if ($rule !== '') {
            [$kind, $value] = explode(':', $rule, 2) + [1 => ''];
            return $this->blockManager->blockRule($kind, $value, ...$arguments);
        }
        $address = (string)$input->getArgument(self::ARG_ADDRESS);
        return $address === '' ? null : $this->blockManager->block($address, ...$arguments);
    }
}

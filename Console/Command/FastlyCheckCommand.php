<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Console\Command;

use MageLion\AiSentinel\Model\Fastly\Preflight;
use Magento\Framework\Console\Cli;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Checks, without changing anything, whether blocks written to Fastly would actually block.
 */
class FastlyCheckCommand extends Command
{
    /**
     * @param Preflight $preflight
     * @param string|null $name
     */
    public function __construct(private readonly Preflight $preflight, ?string $name = null)
    {
        parent::__construct($name);
    }

    /**
     * @inheritDoc
     */
    protected function configure(): void
    {
        $this->setName('magelion:aisentinel:fastly:check')
            ->setDescription(
                'Checks the Fastly connection, the blocklist ACL, the rules dictionary'
                . ' and that the active VCL uses them (read-only).'
            );
        parent::configure();
    }

    /**
     * @inheritDoc
     */
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $result = $this->preflight->check(false);
        foreach ($result['checks'] as $check) {
            $output->writeln(sprintf(
                '%s %s: %s',
                $check['ok'] ? '<info>OK</info>  ' : '<error>FAIL</error>',
                $check['label'],
                $check['detail']
            ));
        }
        $output->writeln($result['ok'] ? '<info>IP blocks: ready.</info>' : '<error>IP blocks: not ready.</error>');
        $output->writeln(
            $result['rules_ok']
                ? '<info>Rule blocks (user agent, fingerprint, path): ready.</info>'
                : '<error>Rule blocks (user agent, fingerprint, path): not ready.</error>'
        );
        return $result['ok'] || $result['rules_ok'] ? Cli::RETURN_SUCCESS : Cli::RETURN_FAILURE;
    }
}

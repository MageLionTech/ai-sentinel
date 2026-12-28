<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Console\Command;

use MageLion\AiSentinel\Api\AllowlistBackendInterface;
use MageLion\AiSentinel\Api\PathRuleBackendInterface;
use MageLion\AiSentinel\Model\Mitigation\Backend\BlockBackendPool;
use Magento\Framework\Console\Cli;
use Magento\Framework\Exception\LocalizedException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Checks, without blocking anything, whether blocks written to the configured block backend (or the
 * one given with --backend) would actually block. Refreshes the cached result shown in the admin.
 */
class BlockCheckCommand extends Command
{
    private const OPTION_BACKEND = 'backend';

    /**
     * @param BlockBackendPool $backendPool
     * @param string|null $name
     */
    public function __construct(private readonly BlockBackendPool $backendPool, ?string $name = null)
    {
        parent::__construct($name);
    }

    /**
     * @inheritDoc
     */
    protected function configure(): void
    {
        $this->setName('magelion:aisentinel:block:check')
            ->setDescription(
                'Checks that the block backend (Fastly, nginx, Cloudflare...) is reachable and set up so that'
                . ' its blocks apply (does not block anything).'
            )
            ->addOption(
                self::OPTION_BACKEND,
                null,
                InputOption::VALUE_REQUIRED,
                'Backend code; default: the configured one.'
            );
        parent::configure();
    }

    /**
     * @inheritDoc
     */
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            $code = (string)$input->getOption(self::OPTION_BACKEND);
            $backend = $code === '' ? $this->backendPool->getActive() : $this->backendPool->get($code);
        } catch (LocalizedException $exception) {
            $output->writeln('<error>' . $exception->getMessage() . '</error>');
            $output->writeln('Available: ' . implode(', ', array_keys($this->backendPool->getOptions())));
            return Cli::RETURN_FAILURE;
        }
        $output->writeln(sprintf('Backend: <info>%s</info> (%s)', $backend->getLabel(), $backend->getCode()));
        $result = $backend->check(false);
        foreach ($result['checks'] as $check) {
            $output->writeln(sprintf(
                '%s %s: %s',
                $check['ok'] ? '<info>OK</info>  ' : (($check['scope'] ?? '') === 'allowlist'
                    ? '<comment>WARN</comment>'
                    : '<error>FAIL</error>'),
                $check['label'],
                $check['detail']
            ));
        }
        $output->writeln($result['ok'] ? '<info>IP blocks: ready.</info>' : '<error>IP blocks: not ready.</error>');
        if ($backend->getRuleTarget() === null) {
            $output->writeln('Rule blocks (user agent, fingerprint, path): not supported by this backend.');
        } else {
            $output->writeln(
                $result['rules_ok']
                    ? '<info>Rule blocks (user agent, fingerprint, path): ready.</info>'
                    : '<error>Rule blocks (user agent, fingerprint, path): not ready.</error>'
            );
        }
        if ($backend instanceof AllowlistBackendInterface) {
            $allowlist = $this->safeCheck(static fn(): array => $backend->checkAllowlist());
            $output->writeln(sprintf(
                $allowlist['ok'] ? '<info>Allowlist: ready.</info> %s' : '<comment>Allowlist: not ready.</comment> %s',
                $allowlist['detail']
            ));
        } else {
            $output->writeln('Allowlist: not supported by this backend (only enforced by the module).');
        }
        if ($backend instanceof PathRuleBackendInterface) {
            $pathRules = $this->safeCheck(static fn(): array => $backend->checkPathRules());
            $output->writeln(sprintf(
                $pathRules['ok']
                    ? '<info>Path rules: ready.</info> %s'
                    : '<comment>Path rules: not ready.</comment> %s',
                $pathRules['detail']
            ));
        } else {
            $output->writeln('Path rules: not supported by this backend.');
        }
        return $result['ok'] || $result['rules_ok'] ? Cli::RETURN_SUCCESS : Cli::RETURN_FAILURE;
    }

    /**
     * Runs an optional check, turning errors into a failed result.
     *
     * @param callable $check
     * @return array{ok: bool, detail: string}
     */
    private function safeCheck(callable $check): array
    {
        try {
            return $check();
        } catch (LocalizedException $exception) {
            return ['ok' => false, 'detail' => $exception->getMessage()];
        }
    }
}

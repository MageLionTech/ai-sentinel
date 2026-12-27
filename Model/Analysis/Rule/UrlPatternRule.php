<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Analysis\Rule;

use MageLion\AiSentinel\Api\RuleInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Analysis\Evidence;
use MageLion\AiSentinel\Model\Analysis\Finding;
use MageLion\AiSentinel\Model\Analysis\Severity;
use Psr\Log\LoggerInterface;

/**
 * Matches the requested URLs against the rule's configured patterns (secret files, webshells, other
 * CMSs...). One class, several rules: each one is a virtual type with its own code, and reads its
 * level and patterns from "magelion_aisentinel/analysis/rule_<code>_level|patterns".
 */
class UrlPatternRule implements RuleInterface
{
    private const MAX_EXAMPLES = 5;
    private const MAX_EXAMPLE_LENGTH = 200;

    /**
     * @param Config $config
     * @param LoggerInterface $logger
     * @param string $code
     * @param string $label
     */
    public function __construct(
        private readonly Config $config,
        private readonly LoggerInterface $logger,
        private readonly string $code,
        private readonly string $label
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return $this->code;
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return (string)__($this->label);
    }

    /**
     * @inheritDoc
     */
    public function evaluate(Evidence $evidence, array $subjects): array
    {
        $level = $this->config->getRuleLevel($this->code);
        $patterns = $this->config->getRulePatterns($this->code);
        if ($level === Severity::DISABLED || $patterns === []) {
            return [];
        }

        /** @var array<string, array{ip: ?string, count: int, examples: string[]}> $matches */
        $matches = [];
        foreach ($evidence->getRequests() as $request) {
            if (!$this->matchesAny($request['url'], $patterns)) {
                continue;
            }
            $key = (string)$request['ip'];
            $matches[$key] ??= ['ip' => $request['ip'], 'count' => 0, 'examples' => []];
            $matches[$key]['count'] += $request['count'];
            $example = mb_substr($request['url'], 0, self::MAX_EXAMPLE_LENGTH);
            if (count($matches[$key]['examples']) < self::MAX_EXAMPLES
                && !in_array($example, $matches[$key]['examples'], true)
            ) {
                $matches[$key]['examples'][] = $example;
            }
        }

        $findings = [];
        foreach ($matches as $match) {
            $findings[] = new Finding(
                ruleCode: $this->code,
                level: $level,
                ip: $match['ip'],
                count: $match['count'],
                examples: $match['examples']
            );
        }
        return $findings;
    }

    /**
     * Tells whether the URL matches any of the patterns, logging PCRE failures.
     *
     * @param string $url
     * @param string[] $patterns Compiled regular expressions.
     * @return bool
     */
    private function matchesAny(string $url, array $patterns): bool
    {
        foreach ($patterns as $pattern) {
            $result = preg_match($pattern, $url);
            if ($result === 1) {
                return true;
            }
            if ($result === false) {
                // PCRE gave up (backtrack limit): visible in the log instead of a silent "no match".
                $this->logger->warning(sprintf(
                    'Rule %s: pattern %s failed on a value: %s',
                    $this->getCode(),
                    $pattern,
                    preg_last_error_msg()
                ));
            }
        }
        return false;
    }
}

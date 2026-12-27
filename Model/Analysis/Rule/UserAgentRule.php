<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Analysis\Rule;

use MageLion\AiSentinel\Api\Data\SubjectInterface;
use MageLion\AiSentinel\Api\RuleInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Analysis\Evidence;
use MageLion\AiSentinel\Model\Analysis\Finding;
use MageLion\AiSentinel\Model\Analysis\Severity;
use Psr\Log\LoggerInterface;

/**
 * Traffic sent with an HTTP library user agent (python-requests, curl, Go...) or with no user agent
 * at all: browsers and search engine crawlers always send one of their own.
 */
class UserAgentRule implements RuleInterface
{
    public const CODE = 'library_user_agent';

    private const EMPTY_EXAMPLE = '(empty)';

    /**
     * @param Config $config
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly Config $config,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return self::CODE;
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return (string)__('Library or empty user agent');
    }

    /**
     * @inheritDoc
     */
    public function evaluate(Evidence $evidence, array $subjects): array
    {
        $level = $this->config->getRuleLevel(self::CODE);
        if ($level === Severity::DISABLED) {
            return [];
        }
        $patterns = $this->config->getRulePatterns(self::CODE);
        return array_merge(
            $this->evaluateProfiles($evidence->getProfiles(), $patterns, $level),
            $this->evaluateSubjects($subjects, $patterns, $level)
        );
    }

    /**
     * Builds findings for the IP profiles whose user agent is empty or matches a pattern.
     *
     * @param array[] $profiles
     * @param string[] $patterns
     * @param int $level
     * @return Finding[]
     */
    private function evaluateProfiles(array $profiles, array $patterns, int $level): array
    {
        $findings = [];
        foreach ($profiles as $profile) {
            $userAgent = $profile['user_agent'];
            if ($userAgent === null) {
                continue;
            }
            if ($userAgent === '' || $this->matchesAny($userAgent, $patterns)) {
                $findings[] = new Finding(
                    ruleCode: self::CODE,
                    level: $level,
                    ip: $profile['ip'],
                    count: max(1, (int)$profile['requests']),
                    examples: [$userAgent === '' ? self::EMPTY_EXAMPLE : $userAgent]
                );
            }
        }
        return $findings;
    }

    /**
     * Builds findings for the user agent subjects that match a pattern.
     *
     * @param array[] $subjects
     * @param string[] $patterns
     * @param int $level
     * @return Finding[]
     */
    private function evaluateSubjects(array $subjects, array $patterns, int $level): array
    {
        $findings = [];
        foreach ($subjects as $subject) {
            if ($subject['type'] === SubjectInterface::TYPE_USER_AGENT
                && $this->matchesAny($subject['value'], $patterns)
            ) {
                $findings[] = new Finding(
                    ruleCode: self::CODE,
                    level: $level,
                    subjectType: SubjectInterface::TYPE_USER_AGENT,
                    subjectValue: $subject['value'],
                    examples: [$subject['value']]
                );
            }
        }
        return $findings;
    }

    /**
     * Checks whether a user agent matches any pattern, logging PCRE failures.
     *
     * @param string $userAgent
     * @param string[] $patterns
     * @return bool
     */
    private function matchesAny(string $userAgent, array $patterns): bool
    {
        foreach ($patterns as $pattern) {
            $result = preg_match($pattern, $userAgent);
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

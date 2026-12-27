<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation\Playbook;

use MageLion\AiSentinel\Api\MitigationPlaybookInterface;
use MageLion\AiSentinel\Helper\Config;
use MageLion\AiSentinel\Model\Mitigation\MitigationType;
use MageLion\AiSentinel\Model\Mitigation\Target;

/**
 * Dispatches each mitigation type to the platform's method and adds what every platform shares
 * (review reminder, placeholders for values that were not safe to embed).
 */
abstract class AbstractPlaybook implements MitigationPlaybookInterface
{
    protected const UA_PLACEHOLDER = '<USER_AGENT_REGEX>';
    protected const PATH_PLACEHOLDER = '<PATH_REGEX>';

    /**
     * @param Config $config
     */
    public function __construct(protected readonly Config $config)
    {
    }

    /**
     * @inheritDoc
     */
    public function render(Target $target): array
    {
        $result = match ($target->getType()) {
            MitigationType::BLOCK_IP => $this->blockIp($target),
            MitigationType::BLOCK_USER_AGENT => $this->blockUserAgent($target),
            MitigationType::BLOCK_PATH => $this->blockPath($target),
            MitigationType::RATE_LIMIT => $this->rateLimit($target),
            default => [],
        };
        $result += ['prerequisites' => [], 'steps' => [], 'undo' => [], 'notes' => []];
        $result['notes'] = array_merge($result['notes'], $this->commonNotes($target));
        return $result;
    }

    /**
     * Returns the notes shared by every platform for the target (review delay, placeholder).
     *
     * @param Target $target
     * @return string[]
     */
    private function commonNotes(Target $target): array
    {
        $notes = [];
        if ($target->getType() === MitigationType::BLOCK_IP) {
            $notes[] = (string)__(
                'Review the block after %1 days: cloud and ISP addresses are reassigned to other customers.',
                $target->getReviewDays()
            );
        }
        if ($this->usesPlaceholder($target)) {
            $notes[] = (string)__(
                // phpcs:ignore Generic.Files.LineLength.TooLong
                'The value contains characters that are not safe to paste into a configuration file, so the snippet uses a placeholder: write the pattern by hand from the value shown above.'
            );
        }
        return $notes;
    }

    /**
     * Builds the instructions to block the IP address of the target.
     *
     * @param Target $target
     * @return array
     */
    abstract protected function blockIp(Target $target): array;

    /**
     * Builds the instructions to block the user agent of the target.
     *
     * @param Target $target
     * @return array
     */
    abstract protected function blockUserAgent(Target $target): array;

    /**
     * Builds the instructions to block the paths probed by the target.
     *
     * @param Target $target
     * @return array
     */
    abstract protected function blockPath(Target $target): array;

    /**
     * Builds the instructions to rate limit the traffic of the target.
     *
     * @param Target $target
     * @return array
     */
    abstract protected function rateLimit(Target $target): array;

    /**
     * Builds one instruction step.
     *
     * @param string $title
     * @param string $text
     * @param string|null $code
     * @return array{title: string, text: string, code: string|null}
     */
    protected function step(string $title, string $text, ?string $code = null): array
    {
        return ['title' => $title, 'text' => $text, 'code' => $code];
    }

    /**
     * Returns the user agent pattern of the target, or a placeholder if it is not safe.
     *
     * @param Target $target
     * @return string
     */
    protected function userAgentPattern(Target $target): string
    {
        return $target->getUserAgentPattern() ?? self::UA_PLACEHOLDER;
    }

    /**
     * Returns the path pattern of the target, or a placeholder if it is not safe.
     *
     * @param Target $target
     * @return string
     */
    protected function pathPattern(Target $target): string
    {
        return $target->getPathPattern() ?? self::PATH_PLACEHOLDER;
    }

    /**
     * Returns a mitigation setting, or the default when it is empty.
     *
     * @param string $field
     * @param string $default
     * @return string
     */
    protected function setting(string $field, string $default): string
    {
        return $this->config->getMitigationSetting($field) ?: $default;
    }

    /**
     * Checks whether the target pattern had to be replaced by a placeholder.
     *
     * @param Target $target
     * @return bool
     */
    private function usesPlaceholder(Target $target): bool
    {
        return ($target->getType() === MitigationType::BLOCK_USER_AGENT && $target->getUserAgentPattern() === null)
            || ($target->getType() === MitigationType::BLOCK_PATH && $target->getPathPattern() === null);
    }
}

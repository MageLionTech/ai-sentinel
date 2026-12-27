<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation\Playbook;

use MageLion\AiSentinel\Model\Mitigation\Target;

/**
 * Any other setup: states what to block and shows the administrator's own notes on how to do it
 * in this project (who to call, which panel...).
 */
class Other extends AbstractPlaybook
{
    /**
     * @inheritDoc
     */
    public function getCode(): string
    {
        return 'other';
    }

    /**
     * @inheritDoc
     */
    public function getLabel(): string
    {
        return (string)__('Other (described in the configuration)');
    }

    /**
     * @inheritDoc
     */
    protected function blockIp(Target $target): array
    {
        return $this->generic(
            (string)__(
                // phpcs:ignore Generic.Files.LineLength.TooLong
                'Block the address below in the CDN, WAF, load balancer or firewall in front of the store (at the edge if possible: cached pages never reach Magento).'
            ),
            (string)$target->getCidr()
        );
    }

    /**
     * @inheritDoc
     */
    protected function blockUserAgent(Target $target): array
    {
        return $this->generic(
            (string)__('Block the requests whose User-Agent header matches the pattern below, at the edge.'),
            $this->userAgentPattern($target)
        );
    }

    /**
     * @inheritDoc
     */
    protected function blockPath(Target $target): array
    {
        return $this->generic(
            (string)__('Block the requests whose path matches the pattern below, at the edge.'),
            $this->pathPattern($target)
        );
    }

    /**
     * @inheritDoc
     */
    protected function rateLimit(Target $target): array
    {
        return $this->generic((string)__('Limit the requests per client IP on the affected paths at the edge.'), null);
    }

    /**
     * Builds a generic step plus the project-specific instructions from the configuration.
     *
     * @param string $text
     * @param string|null $code
     * @return array
     */
    private function generic(string $text, ?string $code): array
    {
        $result = ['steps' => [$this->step((string)__('What to block'), $text, $code)]];
        $notes = trim($this->config->getMitigationSetting('other_description'));
        if ($notes !== '') {
            $result['steps'][] = $this->step((string)__('How to do it in this project'), $notes);
        }
        return $result;
    }
}

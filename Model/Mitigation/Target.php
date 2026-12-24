<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Mitigation;

/**
 * What one mitigation applies to, with every value already validated by code: the IP/CIDR comes
 * from the normalized subject (never from the AI), and a user agent or path is only offered as a
 * literal for snippets when it contains safe characters only; otherwise the playbook uses a
 * placeholder and shows the value as text.
 */
class Target
{
    /**
     * @param string $type One of the MitigationType constants.
     * @param string $subject Human-readable subject ("ip 203.0.113.10").
     * @param int $alertId
     * @param string|null $cidr "203.0.113.10/32" or "2001:db8::/64" for IP mitigations.
     * @param string|null $ip Address (or network address of the CIDR).
     * @param bool $ipv6
     * @param string|null $userAgent As received (untrusted, display only).
     * @param string|null $userAgentPattern Escaped regular expression, only when the value is safe.
     * @param string[] $paths As received (untrusted, display only).
     * @param string|null $pathPattern Escaped regular expression of the safe paths, if any.
     * @param int $reviewDays
     */
    public function __construct(
        private readonly string $type,
        private readonly string $subject,
        private readonly int $alertId,
        private readonly ?string $cidr = null,
        private readonly ?string $ip = null,
        private readonly bool $ipv6 = false,
        private readonly ?string $userAgent = null,
        private readonly ?string $userAgentPattern = null,
        private readonly array $paths = [],
        private readonly ?string $pathPattern = null,
        private readonly int $reviewDays = 30
    ) {
    }

    /**
     * @return string
     */
    public function getType(): string
    {
        return $this->type;
    }

    /**
     * @return string
     */
    public function getSubject(): string
    {
        return $this->subject;
    }

    /**
     * @return int
     */
    public function getAlertId(): int
    {
        return $this->alertId;
    }

    /**
     * @return string|null
     */
    public function getCidr(): ?string
    {
        return $this->cidr;
    }

    /**
     * @return string|null
     */
    public function getIp(): ?string
    {
        return $this->ip;
    }

    /**
     * @return bool
     */
    public function isIpv6(): bool
    {
        return $this->ipv6;
    }

    /**
     * @return bool Whether the CIDR covers more than one address.
     */
    public function isRange(): bool
    {
        return $this->cidr !== null && !str_ends_with($this->cidr, $this->ipv6 ? '/128' : '/32');
    }

    /**
     * @return string|null
     */
    public function getUserAgent(): ?string
    {
        return $this->userAgent;
    }

    /**
     * @return string|null
     */
    public function getUserAgentPattern(): ?string
    {
        return $this->userAgentPattern;
    }

    /**
     * @return string[]
     */
    public function getPaths(): array
    {
        return $this->paths;
    }

    /**
     * @return string|null
     */
    public function getPathPattern(): ?string
    {
        return $this->pathPattern;
    }

    /**
     * @return int
     */
    public function getReviewDays(): int
    {
        return $this->reviewDays;
    }

    /**
     * @return string Comment to leave next to the rule, so it can be traced back to the alert.
     */
    public function getComment(): string
    {
        return sprintf('aisentinel alert #%d %s', $this->alertId, gmdate('Y-m-d'));
    }
}

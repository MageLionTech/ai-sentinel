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
     * Returns the mitigation type.
     *
     * @return string
     */
    public function getType(): string
    {
        return $this->type;
    }

    /**
     * Returns the human-readable subject.
     *
     * @return string
     */
    public function getSubject(): string
    {
        return $this->subject;
    }

    /**
     * Returns the id of the alert the mitigation comes from.
     *
     * @return int
     */
    public function getAlertId(): int
    {
        return $this->alertId;
    }

    /**
     * Returns the CIDR to block, for IP mitigations.
     *
     * @return string|null
     */
    public function getCidr(): ?string
    {
        return $this->cidr;
    }

    /**
     * Returns the address, or the network address of the CIDR.
     *
     * @return string|null
     */
    public function getIp(): ?string
    {
        return $this->ip;
    }

    /**
     * Tells whether the address is IPv6.
     *
     * @return bool
     */
    public function isIpv6(): bool
    {
        return $this->ipv6;
    }

    /**
     * Tells whether the target is a network range.
     *
     * @return bool Whether the CIDR covers more than one address.
     */
    public function isRange(): bool
    {
        return $this->cidr !== null && !str_ends_with($this->cidr, $this->ipv6 ? '/128' : '/32');
    }

    /**
     * Returns the user agent as received, for display only.
     *
     * @return string|null
     */
    public function getUserAgent(): ?string
    {
        return $this->userAgent;
    }

    /**
     * Returns the escaped user agent pattern, when the value is safe.
     *
     * @return string|null
     */
    public function getUserAgentPattern(): ?string
    {
        return $this->userAgentPattern;
    }

    /**
     * Returns the paths as received, for display only.
     *
     * @return string[]
     */
    public function getPaths(): array
    {
        return $this->paths;
    }

    /**
     * Returns the escaped pattern of the safe paths, if any.
     *
     * @return string|null
     */
    public function getPathPattern(): ?string
    {
        return $this->pathPattern;
    }

    /**
     * Returns the number of days after which the mitigation should be reviewed.
     *
     * @return int
     */
    public function getReviewDays(): int
    {
        return $this->reviewDays;
    }

    /**
     * Builds the comment that traces a rule back to the alert.
     *
     * @return string Comment to leave next to the rule, so it can be traced back to the alert.
     */
    public function getComment(): string
    {
        return sprintf('aisentinel alert #%d %s', $this->alertId, gmdate('Y-m-d'));
    }
}

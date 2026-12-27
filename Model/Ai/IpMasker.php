<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Ai;

use MageLion\AiSentinel\Model\Config\Source\IpDisclosure;

/**
 * Reduces the IP addresses sent to the AI provider (personal data) to what the configured
 * disclosure allows: the full address, its network prefix, or only the subject reference.
 * Applied to every string of the data, since IPs also appear inside titles and source context.
 */
class IpMasker
{
    private const IPV4_PATTERN = '/(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/';
    private const IPV6_CANDIDATE_PATTERN = '/(?<![0-9a-f:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![0-9a-f:])/i';
    private const UNKNOWN_IP = '[ip]';

    /**
     * @param string $mode One of the IpDisclosure constants.
     * @param string[] $references Canonical IP => subject reference ("s1"...).
     */
    public function __construct(
        private readonly string $mode = IpDisclosure::PREFIX,
        private readonly array $references = []
    ) {
    }

    /**
     * Masks one IP according to the configured disclosure mode.
     *
     * @param string $ip Canonical IP.
     * @return string
     */
    public function maskIp(string $ip): string
    {
        if ($this->mode === IpDisclosure::FULL) {
            return $ip;
        }
        if ($this->mode === IpDisclosure::NONE) {
            return $this->references[$ip] ?? self::UNKNOWN_IP;
        }
        return $this->prefix($ip) ?? self::UNKNOWN_IP;
    }

    /**
     * Masks the IPs found in a value, recursing into arrays.
     *
     * @param mixed $data Scalar or nested array.
     * @return mixed The same structure with every IP in its strings (and keys) masked.
     */
    public function maskData(mixed $data): mixed
    {
        if (is_string($data)) {
            return $this->maskText($data);
        }
        if (!is_array($data)) {
            return $data;
        }
        $masked = [];
        foreach ($data as $key => $value) {
            $masked[is_string($key) ? $this->maskText($key) : $key] = $this->maskData($value);
        }
        return $masked;
    }

    /**
     * Replaces every valid IPv4 and IPv6 address in a text with its masked form.
     *
     * @param string $text
     * @return string
     */
    public function maskText(string $text): string
    {
        if ($this->mode === IpDisclosure::FULL) {
            return $text;
        }
        $text = (string)preg_replace_callback(
            self::IPV4_PATTERN,
            fn(array $match): string => filter_var($match[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
                ? $this->maskIp($match[0])
                : $match[0],
            $text
        );
        return (string)preg_replace_callback(
            self::IPV6_CANDIDATE_PATTERN,
            fn(array $match): string => filter_var($match[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)
                ? $this->maskIp((string)inet_ntop((string)inet_pton($match[0])))
                : $match[0],
            $text
        );
    }

    /**
     * Returns the /24 (IPv4) or /48 (IPv6) prefix of an IP.
     *
     * @param string $ip
     * @return string|null "203.0.113.0/24" or "2001:db8:1::/48".
     */
    private function prefix(string $ip): ?string
    {
        $packed = @inet_pton($ip); // phpcs:ignore Generic.PHP.NoSilencedErrors -- invalid input is expected here
        if ($packed === false) {
            return null;
        }
        if (strlen($packed) === 4) {
            return inet_ntop(substr($packed, 0, 3) . "\0") . '/24';
        }
        return inet_ntop(substr($packed, 0, 6) . str_repeat("\0", 10)) . '/48';
    }
}

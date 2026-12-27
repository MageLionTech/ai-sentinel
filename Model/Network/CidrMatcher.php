<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Network;

/**
 * IPv4/IPv6 address and CIDR helpers. Pure functions, no configuration: used for the sender
 * restriction of the webhook now, and for the allowlist checks before any blocking action later.
 */
class CidrMatcher
{
    /**
     * Returns the canonical textual form of an IP address.
     *
     * @param string $ip
     * @return string|null Canonical textual form (e.g. compressed, lowercase IPv6), null if not an IP.
     */
    public function normalizeIp(string $ip): ?string
    {
        $binary = $this->pack($ip);
        if ($binary === null) {
            return null;
        }
        $canonical = inet_ntop($binary);
        return $canonical === false ? null : $canonical;
    }

    /**
     * Returns the canonical form of an IP or CIDR entry, validating its prefix length.
     *
     * @param string $entry An IP or "IP/prefix".
     * @return string|null Canonical "IP" or "IP/prefix", null if invalid.
     */
    public function normalizeCidr(string $entry): ?string
    {
        $entry = trim($entry);
        if (!str_contains($entry, '/')) {
            return $this->normalizeIp($entry);
        }
        [$address, $prefix] = explode('/', $entry, 2);
        $ip = $this->normalizeIp($address);
        if ($ip === null || !ctype_digit($prefix)) {
            return null;
        }
        $maxPrefix = str_contains($ip, ':') ? 128 : 32;
        $prefixLength = (int)$prefix;
        if ($prefixLength > $maxPrefix) {
            return null;
        }
        return $ip . '/' . $prefixLength;
    }

    /**
     * Parses a list of IPs and CIDR ranges into unique canonical entries.
     *
     * @param string $list IPs/CIDRs separated by new lines, commas or spaces.
     * @return string[] Valid, canonical entries (invalid ones are dropped).
     */
    public function parseList(string $list): array
    {
        $entries = [];
        foreach (preg_split('/[\s,]+/', $list, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $candidate) {
            $normalized = $this->normalizeCidr($candidate);
            if ($normalized !== null) {
                $entries[$normalized] = $normalized;
            }
        }
        return array_values($entries);
    }

    /**
     * Checks whether an IP address belongs to any of the given CIDR ranges.
     *
     * @param string $ip
     * @param string[] $cidrs Canonical entries as returned by parseList().
     * @return bool
     */
    public function matchesAny(string $ip, array $cidrs): bool
    {
        $ipBinary = $this->pack($ip);
        if ($ipBinary === null) {
            return false;
        }
        foreach ($cidrs as $cidr) {
            if ($this->matches($ipBinary, $cidr)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Checks whether a packed address belongs to a CIDR range.
     *
     * @param string $ipBinary Packed address (inet_pton).
     * @param string $cidr
     * @return bool
     */
    private function matches(string $ipBinary, string $cidr): bool
    {
        [$network, $prefix] = array_pad(explode('/', $cidr, 2), 2, null);
        $networkBinary = $this->pack((string)$network);
        // Different families (IPv4 vs IPv6) never match each other.
        if ($networkBinary === null || strlen($networkBinary) !== strlen($ipBinary)) {
            return false;
        }
        $bits = $prefix === null ? strlen($ipBinary) * 8 : (int)$prefix;
        $fullBytes = intdiv($bits, 8);
        if (strncmp($ipBinary, $networkBinary, $fullBytes) !== 0) {
            return false;
        }
        $remainingBits = $bits % 8;
        if ($remainingBits === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $remainingBits)) & 0xFF;
        return (ord($ipBinary[$fullBytes]) & $mask) === (ord($networkBinary[$fullBytes]) & $mask);
    }

    /**
     * Whether two CIDRs share at least one address (either contains the other).
     *
     * @param string $cidrA Canonical "IP" or "IP/prefix".
     * @param string $cidrB
     * @return bool False when the families differ or a value is invalid.
     */
    public function overlaps(string $cidrA, string $cidrB): bool
    {
        [$networkA, $prefixA] = array_pad(explode('/', $cidrA, 2), 2, null);
        [$networkB, $prefixB] = array_pad(explode('/', $cidrB, 2), 2, null);
        $binaryA = $this->pack((string)$networkA);
        $binaryB = $this->pack((string)$networkB);
        if ($binaryA === null || $binaryB === null || strlen($binaryA) !== strlen($binaryB)) {
            return false;
        }
        $bitsA = $prefixA === null ? strlen($binaryA) * 8 : (int)$prefixA;
        $bitsB = $prefixB === null ? strlen($binaryB) * 8 : (int)$prefixB;
        // The shorter prefix is the wider network: the other overlaps if it lies inside it.
        return $bitsA <= $bitsB
            ? $this->matches($binaryB, $cidrA)
            : $this->matches($binaryA, $cidrB);
    }

    /**
     * Checks whether a CIDR range overlaps any of the given ranges.
     *
     * @param string $cidr
     * @param string[] $cidrs Canonical entries as returned by parseList().
     * @return bool
     */
    public function overlapsAny(string $cidr, array $cidrs): bool
    {
        foreach ($cidrs as $candidate) {
            if ($this->overlaps($cidr, $candidate)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Converts an IP address to its packed binary form.
     *
     * @param string $ip
     * @return string|null Packed address, null if not a valid IPv4/IPv6 address. Validated first,
     *     so inet_pton() never emits a warning. An IPv4-mapped IPv6 address ("::ffff:192.0.2.1")
     *     packs as the IPv4 address it wraps, so it is matched against IPv4 ranges and allowlists.
     */
    private function pack(string $ip): ?string
    {
        $ip = trim($ip);
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        $binary = inet_pton($ip);
        if ($binary === false) {
            return null;
        }
        if (strlen($binary) === 16 && substr($binary, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            return substr($binary, 12);
        }
        return $binary;
    }
}

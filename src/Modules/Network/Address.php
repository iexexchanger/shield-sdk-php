<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Network;

use InvalidArgumentException;

/**
 * Normalize network addresses before comparing trusted peers or deriving references. Use
 * packed bytes to keep IPv4 and IPv6 prefixes in separate address spaces.
 *
 * @internal
 * @internal
 */
final class Address
{
    /**
     * Walk the forwarding chain from the nearest trusted proxy to the first external
     * address. Discard all earlier entries, which may be controlled by the sender. Return
     * the selected address in packed form.
     *
     * @param list<string> $trustedProxies
     *
     * @throws InvalidArgumentException If the chain cannot be resolved or a configured prefix is invalid.
     */
    public static function origin(
        #[\SensitiveParameter]
        string $peer,
        #[\SensitiveParameter]
        ?string $forwardedFor,
        array $trustedProxies,
    ): string {
        $address = self::packed($peer);

        if (!self::trusted($address, $trustedProxies)) {
            return $address;
        }

        if (
            !$forwardedFor
            || strlen($forwardedFor) > 1024
            || strpbrk($forwardedFor, "\r\n\0") !== false
            || substr_count($forwardedFor, ',') >= 16
        ) {
            throw new InvalidArgumentException('invalid_forwarded_chain');
        }

        foreach (array_reverse(explode(',', $forwardedFor)) as $node) {
            $address = self::packed(trim($node, " \t"));

            if (!self::trusted($address, $trustedProxies)) {
                return $address;
            }
        }

        throw new InvalidArgumentException('invalid_forwarded_chain');
    }

    /**
     * Convert an IP literal to bytes, treating IPv4 and its mapped IPv6 representation
     * identically. Reject malformed addresses, port suffixes and zone identifiers.
     */
    public static function packed(#[\SensitiveParameter] string $address): string
    {
        if (!filter_var($address, FILTER_VALIDATE_IP)) {
            throw new InvalidArgumentException('invalid_network_address');
        }

        $packed = inet_pton($address);
        if ($packed === false) {
            throw new InvalidArgumentException('invalid_network_address');
        }

        if (strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10)."\xff\xff")) {
            return substr($packed, 12);
        }

        return $packed;
    }

    /**
     * Compare a packed address with configured hosts or CIDR ranges of the same family. Use
     * IPv4 prefixes for mapped addresses and reject a zero-bit mask that would trust every
     * peer.
     *
     * @param list<string> $ranges
     */
    public static function trusted(#[\SensitiveParameter] string $address, array $ranges): bool
    {
        /*
         * Validate all remaining prefixes after a match. Otherwise a malformed entry could
         * remain undetected until the proxy configuration or request path changes.
         */
        $matched = false;

        foreach ($ranges as $range) {
            [$network, $bits] = self::prefix($range);
            if (
                strlen($network) === strlen($address)
                && $network === self::masked($address, $bits)
            ) {
                $matched = true;
            }
        }

        return $matched;
    }

    /**
     * Parse one trusted host or network in canonical form. A host without a mask covers only
     * itself. Reject invalid prefix lengths and nonzero host bits.
     *
     * @return array{string,int} Packed network and prefix length.
     */
    public static function prefix(string $range): array
    {
        $parts = explode('/', $range, 2);
        $network = self::packed($parts[0]);
        $length = $parts[1] ?? null;

        if ($length !== null && !preg_match('/^[1-9][0-9]{0,2}$/D', $length)) {
            throw new InvalidArgumentException('invalid_proxy_prefix');
        }

        $bits = $length === null ? strlen($network) * 8 : (int) $length;

        if ($bits > strlen($network) * 8 || self::masked($network, $bits) !== $network) {
            throw new InvalidArgumentException('invalid_proxy_prefix');
        }

        return [$network, $bits];
    }

    /**
     * Clear host bits directly in the packed address. Byte operations retain every
     * significant bit of an IPv6 prefix without converting it to a floating-point number.
     */
    public static function masked(#[\SensitiveParameter] string $address, int $bits): string
    {
        for ($i = 0; $i < strlen($address); $i++) {
            $keep = min(8, max(0, $bits - $i * 8));
            $address[$i] = chr(ord($address[$i]) & (0xff << (8 - $keep)));
        }

        return $address;
    }
}

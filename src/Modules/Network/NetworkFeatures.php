<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Network;

use IEXExchanger\Shield\Core\Validation\Fields;
use InvalidArgumentException;

/**
 * Derive network evidence from a server-observed peer and an administrator-defined proxy
 * chain. Only honor forwarding information supplied by a trusted peer.
 *
 * @internal
 *
 * @phpstan-type Options array{ipv4?: int, ipv6?: int, version?: string, asn?: int, country?: string}
 * @phpstan-type References array{ip_ref: string, prefix_ref: string, asn_ref?: string, country_ref?: string}
 * @phpstan-type Observation array{status: 'known', network: References}
 *     |array{status: 'missing', reason: string}
 *     |array{status: 'conflict', reason: 'origin_disagreement'}
 */
final class NetworkFeatures
{
    /**
     * Network classes recognized by a local directory and the registration adapter. A missing
     * range has no category and is recorded separately from a successful match.
     */
    public const array CATEGORIES = [
        'datacenter',
        'mobile',
        'shared',
        'residential',
        'hosting',
        'proxy',
        'vpn',
        'corporate',
    ];

    /**
     * Index canonical prefixes by address family and mask length,
     * rejecting the entire snapshot on a duplicate or invalid entry.
     * Search longer masks first so a narrow range takes precedence. Check
     * the captured expiry on every lookup before consulting the index.
     *
     * @param iterable<array{prefix:string,category:string}> $ranges
     *
     * @throws InvalidArgumentException If the snapshot is empty, expired or inconsistent.
     */
    public static function directory(iterable $ranges, string $version, int $validUntil): \Closure
    {
        if (!Fields::validId($version) || $validUntil <= time()) {
            throw new InvalidArgumentException('invalid_network_directory');
        }

        $index = [];

        foreach ($ranges as $row) {
            if (
                !is_array($row)
                || !is_string($row['prefix'] ?? null)
                || !in_array($row['category'] ?? null, self::CATEGORIES, true)
            ) {
                throw new InvalidArgumentException('invalid_network_directory');
            }
            [$network, $bits] = Address::prefix($row['prefix']);
            if (isset($index[strlen($network)][$bits][$network])) {
                throw new InvalidArgumentException('duplicate_network_prefix');
            }
            $index[strlen($network)][$bits][$network] = $row['category'];
        }

        if (!$index) {
            throw new InvalidArgumentException('empty_network_directory');
        }

        foreach (array_keys($index) as $size) {
            krsort($index[$size], SORT_NUMERIC);
        }

        return static function (#[\SensitiveParameter] string $origin) use ($index, $version, $validUntil): ?array {
            $now = time();

            if ($now >= $validUntil) {
                return ['expired' => true];
            }

            $address = Address::packed($origin);

            foreach ($index[strlen($address)] ?? [] as $bits => $entries) {
                $category = $entries[Address::masked($address, $bits)] ?? null;

                if ($category !== null) {
                    return ['category' => $category, 'version' => $version, 'observed_at' => $now];
                }
            }

            return null;
        };
    }

    /**
     * Use packed address bytes and a masked prefix to normalize equivalent representations.
     * Bind each digest to the profile, key version and signal type. Validate optional ASN
     * and country values before deriving their independent references.
     *
     * @param list<string> $trustedProxies
     * @param Options $options
     *
     * @return References
     */
    public static function extract(
        #[\SensitiveParameter]
        string $peer,
        #[\SensitiveParameter]
        ?string $forwardedFor,
        array $trustedProxies,
        #[\SensitiveParameter]
        string $secret,
        string $profile,
        array $options = [],
    ): array {
        $version = $options['version'] ?? '1';

        if (!is_string($version) || !preg_match('/^[a-zA-Z0-9_-]{1,32}$/D', $version)
            || !preg_match('/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$/D', $profile)
            || strlen($secret) < 32
        ) {
            throw new InvalidArgumentException('invalid_network_context');
        }

        $address = Address::origin($peer, $forwardedFor, $trustedProxies);
        $bits = strlen($address) === 4 ? ($options['ipv4'] ?? 24) : ($options['ipv6'] ?? 64);

        if (!is_int($bits) || $bits < 1 || $bits > strlen($address) * 8) {
            throw new InvalidArgumentException('invalid_network_prefix');
        }

        /*
         * Bind each reference to its purpose and profile. Reusing a secret version between two
         * projects must never make their network observations interchangeable.
         */
        $scope = "shield-network-v1\0".$profile."\0".$version."\0";
        $prefix = bin2hex(Address::masked($address, $bits)).'/'.$bits;
        $features = [
            'ip_ref' => hash_hmac('sha256', $scope."ip\0".bin2hex($address), $secret),
            'prefix_ref' => hash_hmac('sha256', $scope."prefix\0".$prefix, $secret),
        ];
        if (isset($options['asn'])) {
            $asn = $options['asn'];

            if (!is_int($asn) || $asn < 1 || $asn > 4294967295) {
                throw new InvalidArgumentException('invalid_network_asn');
            }
            $features['asn_ref'] = hash_hmac('sha256', $scope."asn\0".$asn, $secret);
        }

        if (array_key_exists('country', $options)) {
            $country = $options['country'];

            if (!is_string($country) || !preg_match('/^[A-Za-z]{2}$/D', $country)) {
                throw new InvalidArgumentException('invalid_network_country');
            }
            $features['country_ref'] = hash_hmac('sha256', $scope."country\0".strtoupper($country), $secret);
        }

        return $features;
    }

    /**
     * Derive references for the selected peer and any independently
     * verified origin using the same profile and key. On disagreement,
     * discard both results. Convert malformed addresses or forwarding
     * chains to missing evidence and let configuration errors reach the
     * caller.
     *
     * @param list<string> $trustedProxies
     * @param Options $options
     *
     * @return Observation
     */
    public static function observe(
        #[\SensitiveParameter]
        ?string $peer,
        #[\SensitiveParameter]
        ?string $forwardedFor,
        array $trustedProxies,
        #[\SensitiveParameter]
        string $secret,
        string $profile,
        array $options = [],
        #[\SensitiveParameter]
        ?string $verifiedOrigin = null,
    ): array {
        if ($peer === null || $peer === '') {
            return ['status' => 'missing', 'reason' => 'no_peer'];
        }

        try {
            $network = self::extract($peer, $forwardedFor, $trustedProxies, $secret, $profile, $options);

            if ($verifiedOrigin !== null) {
                $other = self::extract($verifiedOrigin, null, [], $secret, $profile, $options);

                if (!hash_equals($network['ip_ref'], $other['ip_ref'])) {
                    return ['status' => 'conflict', 'reason' => 'origin_disagreement'];
                }
            }

            return ['status' => 'known', 'network' => $network];
        } catch (InvalidArgumentException $error) {
            if (in_array($error->getMessage(), ['invalid_forwarded_chain', 'invalid_network_address'], true)) {
                return ['status' => 'missing', 'reason' => $error->getMessage()];
            }

            throw $error;
        }
    }

    /**
     * Count missing and conflicting observations separately from known IP references. Flag a
     * gateway only when at least 20 observations are known and a single reference accounts
     * for at least 90 percent of those known observations.
     *
     * @param iterable<array{status: 'known', network: array{ip_ref: string}}|array{status: 'missing'|'conflict'}> $observations
     *
     * @return array{known: int, missing: int, conflict: int, largest_group: int, check_gateway: bool}
     */
    public static function diagnose(#[\SensitiveParameter] iterable $observations): array
    {
        $result = ['known' => 0, 'missing' => 0, 'conflict' => 0, 'largest_group' => 0];
        $groups = [];
        $seen = 0;

        foreach ($observations as $row) {
            $seen++;

            if ($seen > 10000) {
                throw new InvalidArgumentException('network_window_too_large');
            }

            $status = $row['status'] ?? null;

            if ($status === 'conflict' || $status === 'missing') {
                $result[$status]++;
                continue;
            }

            $ref = $row['network']['ip_ref'] ?? null;

            if ($status !== 'known' || !is_string($ref) || !preg_match('/^[a-f0-9]{64}$/D', $ref)) {
                throw new InvalidArgumentException('invalid_network_observation');
            }
            $result['known']++;
            $groups[$ref] = ($groups[$ref] ?? 0) + 1;
            $result['largest_group'] = max($result['largest_group'], $groups[$ref]);
        }
        $result['check_gateway'] = $result['known'] >= 20 && $result['largest_group'] * 10 >= $result['known'] * 9;

        return $result;
    }

    /**
     * Require distinct key versions, then derive both sets of references from identical
     * peer, proxy and prefix inputs. Each key supplies its own version so the two results
     * remain comparable with observations recorded on either side of the rotation.
     *
     * @param list<string> $trustedProxies
     * @param array{version: string, secret: string} $current
     * @param array{version: string, secret: string} $previous
     * @param Options $options Each key provides its own version for this operation.
     *
     * @return array{current: References, previous: References}
     */
    public static function transition(
        #[\SensitiveParameter]
        string $peer,
        #[\SensitiveParameter]
        ?string $forwardedFor,
        array $trustedProxies,
        string $profile,
        #[\SensitiveParameter]
        array $current,
        #[\SensitiveParameter]
        array $previous,
        array $options = [],
    ): array {
        if (
            !isset($current['version'], $previous['version'], $current['secret'], $previous['secret'])
            || $current['version'] === $previous['version']
        ) {
            throw new InvalidArgumentException('invalid_network_rotation');
        }

        $pairs = [];

        foreach (['current' => $current, 'previous' => $previous] as $key => $config) {
            $options['version'] = $config['version'];
            $pairs[$key] = self::extract(
                $peer,
                $forwardedFor,
                $trustedProxies,
                $config['secret'],
                $profile,
                $options
            );
        }

        return $pairs;
    }

    /**
     * Normalize letter case and reject oversized names, numeric final labels, reserved
     * suffixes and malformed DNS labels. Exclude the example domains and their subdomains
     * even though their individual labels pass the syntax checks.
     */
    public static function isPublicHostname(#[\SensitiveParameter] string $host): bool
    {
        $host = strtolower($host);
        $labels = explode('.', $host);
        $last = end($labels);

        if (
            strlen($host) > 253
            || count($labels) < 2
            || preg_match('/^[0-9]+$/D', $last)
            || in_array($last, ['local', 'localhost', 'internal', 'invalid', 'example', 'test', 'onion', 'arpa', 'alt'], true)
        ) {
            return false;
        }

        foreach ($labels as $label) {
            if (!preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/D', $label)) {
                return false;
            }
        }

        return !in_array(implode('.', array_slice($labels, -2)), ['example.net', 'example.com', 'example.org'], true);
    }

    /**
     * Apply the trusted proxy rules before filtering private, documentation and other
     * reserved ranges. Restrict IPv6 origins to the supported global range. Convert the
     * selected bytes to text only after the address passes both filters.
     *
     * @param list<string> $trustedProxies
     */
    public static function publicOrigin(
        #[\SensitiveParameter]
        string $peer,
        #[\SensitiveParameter]
        ?string $forwardedFor,
        array $trustedProxies,
    ): ?string {
        $address = Address::origin($peer, $forwardedFor, $trustedProxies);
        $reserved = [
            '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
            '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16',
            '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/3',
            '2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20',
        ];
        if (
            (strlen($address) === 16 && !Address::trusted($address, ['2000::/3']))
            || Address::trusted($address, $reserved)
        ) {
            return null;
        }

        $origin = inet_ntop($address);
        if ($origin === false) {
            throw new InvalidArgumentException('invalid_network_address');
        }

        return $origin;
    }
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Network;

use InvalidArgumentException;

/**
 * Resolve visitor addresses and prepare network signals from server observations. These
 * operations run locally. The application chooses whether to keep the resolved address
 * private or submit the derived references with a check.
 *
 * @phpstan-import-type Options from NetworkFeatures
 * @phpstan-import-type References from NetworkFeatures
 * @phpstan-import-type Observation from NetworkFeatures
 */
final readonly class Network
{
    /**
     * Build a local lookup from one versioned set of network prefixes.
     * Supply its absolute expiry in Unix seconds and install the returned
     * closure only after construction succeeds. The closure distinguishes
     * an expired snapshot from an address that has no matching prefix.
     *
     * @param iterable<array{prefix:string,category:string}> $ranges
     *
     * @throws InvalidArgumentException If the snapshot is empty, expired or inconsistent.
     */
    public function directory(iterable $ranges, string $version, int $validUntil): \Closure
    {
        return NetworkFeatures::directory($ranges, $version, $validUntil);
    }

    /**
     * Resolve the visitor behind trusted proxies and return project-specific IP and prefix
     * references. Supply optional ASN and country values from a trusted source. When
     * including a country reference in an assessment, also set source to local and supply
     * the time of observation.
     *
     * @param list<string> $trustedProxies
     * @param Options $options
     *
     * @return References
     */
    public function extract(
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
        return NetworkFeatures::extract($peer, $forwardedFor, $trustedProxies, $secret, $profile, $options);
    }

    /**
     * Record whether a visitor address was available and consistent. Supply
     * a second origin only when independently verified by your proxy. A
     * known result includes network references. Missing or conflicting
     * observations carry a reason that can be kept in local diagnostics.
     *
     * @param list<string> $trustedProxies
     * @param Options $options
     *
     * @return Observation
     */
    public function observe(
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
        return NetworkFeatures::observe(
            $peer,
            $forwardedFor,
            $trustedProxies,
            $secret,
            $profile,
            $options,
            $verifiedOrigin,
        );
    }

    /**
     * Summarize up to 10,000 observations for one project and route over a
     * period chosen by the application. The gateway flag suggests checking
     * proxy configuration. A shared office can produce the same
     * concentration, so keep this diagnostic separate from visitor risk.
     *
     * @param iterable<array{status: 'known', network: array{ip_ref: string}}|array{status: 'missing'|'conflict'}> $observations
     *
     * @return array{known: int, missing: int, conflict: int, largest_group: int, check_gateway: bool}
     */
    public function diagnose(#[\SensitiveParameter] iterable $observations): array
    {
        return NetworkFeatures::diagnose($observations);
    }

    /**
     * Compute current and previous references for the same observation during key rotation.
     * Use the old IP reference as previous_ip_ref only for the overlap period. Keep the two
     * secrets local and stop attaching the previous reference when the transition ends.
     *
     * @param list<string> $trustedProxies
     * @param array{version: string, secret: string} $current
     * @param array{version: string, secret: string} $previous
     * @param Options $options Each key provides its own version for this operation.
     *
     * @return array{current: References, previous: References}
     */
    public function transition(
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
        return NetworkFeatures::transition(
            $peer,
            $forwardedFor,
            $trustedProxies,
            $profile,
            $current,
            $previous,
            $options,
        );
    }

    /**
     * Check a normalized ASCII hostname before considering it for public routing. The check
     * examines labels and reserved names locally. It performs no DNS lookup, so validate
     * resolved addresses independently before opening a connection.
     */
    public function isPublicHostname(#[\SensitiveParameter] string $host): bool
    {
        return NetworkFeatures::isPublicHostname($host);
    }

    /**
     * Resolve the public visitor IP from a socket peer and the trusted
     * portion of its forwarding chain. The returned value is a raw address.
     * A null result means the resolved address falls outside the supported
     * public ranges and should be omitted from visitor evidence.
     *
     * @param list<string> $trustedProxies
     */
    public function publicOrigin(
        #[\SensitiveParameter]
        string $peer,
        #[\SensitiveParameter]
        ?string $forwardedFor,
        array $trustedProxies,
    ): ?string {
        return NetworkFeatures::publicOrigin($peer, $forwardedFor, $trustedProxies);
    }
}

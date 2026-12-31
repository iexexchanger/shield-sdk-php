<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Protocol;

use IEXExchanger\Shield\Core\Validation\Fields;

/**
 * Validate nested command data against a closed set of fields for each signal. Unknown
 * nested keys must be rejected before any personal data reaches the transport.
 *
 * @internal
 */
final class CommandSignals
{
    private const array BEHAVIOR_LIMITS = [
        'form_duration_ms' => 86400000,
        'session_age_seconds' => 31536000,
        'previous_attempts' => 1000000,
        'completed_orders' => 1000000,
        'unpaid_orders' => 1000000,
    ];

    private const array GROUPS = [
        'actor' => ['type', 'session_ref', 'user_ref', 'automated', 'account_age_days'],
        'network' => [
            'ip', 'tor', 'source', 'observed_at', 'ip_ref', 'prefix_ref',
            'asn_ref', 'country_ref', 'category', 'source_version', 'previous_ip_ref',
        ],
        'email' => [
            'domain', 'address', 'address_ref', 'verified', 'generated_name_signal',
            'family_v2_ref', 'family_version', 'name_pattern', 'spelling_confirmed', 'previous_address_ref',
        ],
        'exchange' => [
            'direction_ref', 'operation_ref', 'from', 'to', 'amount_band', 'recipient_ref',
            'active_unpaid_count', 'unpaid_unavailable', 'reserve_percent', 'pressure',
        ],
    ];

    /**
     * Select the schema for a group. The actor type and the event type
     * belong to different vocabularies, even though both are named type.
     */
    public static function accepts(string $name, #[\SensitiveParameter] mixed $value): bool
    {
        if ($name === 'behavior') {
            return self::validBehavior($value);
        }

        if (!isset(self::GROUPS[$name])) {
            $field = $name === 'type' ? 'event.type' : $name;

            return CommandFields::accepts($field, $value);
        }

        /*
         * PHP encodes an empty array as a JSON list. Every supplied signal
         * group must serialize as an object containing named properties.
         */
        if (!is_array($value) || array_is_list($value) || array_diff(array_keys($value), self::GROUPS[$name])) {
            return false;
        }

        if ($name === 'email' && !self::validMail($value)) {
            return false;
        }

        if ($name === 'network' && !self::validNetwork($value)) {
            return false;
        }

        if ($name === 'exchange' && isset($value['active_unpaid_count']) && ($value['unpaid_unavailable'] ?? false) === true) {
            return false;
        }

        foreach ($value as $key => $item) {
            $valid = $name === 'exchange' && $key === 'pressure'
                ? self::validPressure($item)
                : CommandFields::accepts($key === 'type' ? 'actor.type' : $key, $item);

            if (!$valid) {
                return false;
            }
        }

        return true;
    }

    /**
     * Raw addresses and pseudonymous address references identify different
     * representations of a peer. Match the local source and observation
     * time to an actual country, Tor or network classification result.
     * Bare timestamps would give a false impression of fresh evidence.
     *
     * @param array<string, mixed> $network
     */
    private static function validNetwork(array $network): bool
    {
        if (
            isset($network['ip'])
            && (isset($network['ip_ref']) || isset($network['previous_ip_ref']))
        ) {
            return false;
        }

        if (isset($network['previous_ip_ref'])
            && (!Fields::validDigest($network['ip_ref'] ?? null) || $network['previous_ip_ref'] === $network['ip_ref'])
        ) {
            return false;
        }

        $observed = isset($network['country_ref']) || isset($network['tor']) || isset($network['category']);

        if (!$observed) {
            return !isset($network['source']) && !isset($network['source_version']) && !isset($network['observed_at']);
        }

        return ($network['source'] ?? null) === 'local' && is_string($network['observed_at'] ?? null);
    }

    /**
     * Keep raw mail separate from derived signals. Family and pattern data
     * describe a specific pseudonymous recipient. During secret rotation the
     * old and new references must be distinct full-length digests.
     *
     * @param array<string, mixed> $mail
     */
    private static function validMail(#[\SensitiveParameter] array $mail): bool
    {
        if (isset($mail['address'])) {
            return !array_diff(array_keys($mail), ['address', 'verified', 'spelling_confirmed']);
        }

        if (isset($mail['previous_address_ref'])
            && (!Fields::validDigest($mail['address_ref'] ?? null) || $mail['previous_address_ref'] === $mail['address_ref'])
        ) {
            return false;
        }

        if (isset($mail['family_version']) !== isset($mail['family_v2_ref'])) {
            return false;
        }

        return (!isset($mail['family_version']) && !isset($mail['name_pattern']))
            || isset($mail['domain'], $mail['address_ref']);
    }

    /**
     * Bound behavior metrics using the limits of each measurement. Reject extra keys to
     * keep raw browser or session details out of the request.
     */
    private static function validBehavior(#[\SensitiveParameter] mixed $values): bool
    {
        if (!is_array($values) || $values === []) {
            return false;
        }

        foreach ($values as $name => $value) {
            if (
                !isset(self::BEHAVIOR_LIMITS[$name])
                || !is_int($value)
                || $value < 0
                || $value > self::BEHAVIOR_LIMITS[$name]
            ) {
                return false;
            }
        }

        return true;
    }

    /**
     * Check ratios against the same aggregate interval. Reject totals that could not be
     * produced by a consistent reservation window.
     */
    private static function validPressure(mixed $values): bool
    {
        $limits = [
            'percent_minutes' => 144000,
            'peak_percent' => 100,
            'open_count' => 1000000,
            'sample_size' => 1000000,
            'expired_percent' => 100,
            'cancelled_percent' => 100,
        ];
        if (
            !is_array($values)
            || !is_bool($values['provider_incident'] ?? null)
            || array_diff(array_keys($values), array_keys($limits), ['provider_incident', 'delay_percent', 'minimum_history'])
        ) {
            return false;
        }

        if (array_key_exists('minimum_history', $values)) {
            if (!Fields::inRange($values['minimum_history'], 5, 1_000_000)) {
                return false;
            }
        }

        if (array_key_exists('delay_percent', $values)) {
            $limits['delay_percent'] = 1000;
        }

        foreach ($limits as $name => $maximum) {
            if (!Fields::inRange($values[$name] ?? null, 0, $maximum)) {
                return false;
            }
        }

        $negative = $values['expired_percent'] + $values['cancelled_percent'];

        return $negative <= 100 && ($values['sample_size'] > 0 || $negative === 0)
            && $values['percent_minutes'] <= 1440 * $values['peak_percent'];
    }
}

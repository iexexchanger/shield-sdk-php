<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Modules\Mail\MailSeries;

/**
 * Validate mail observations, alias counts and registration waves. Reuse the same checks
 * for single-address lookups and complete assessment responses.
 *
 * @internal
 */
final class MailEvidence
{
    private const array CATEGORIES = [
        'syntax',
        'route',
        'generation',
        'service',
        'delivery',
        'ownership',
        'abuse',
    ];

    private const array ACTIONS = [
        'wait',
        'review',
        'verify_ownership',
        'correct_address',
        'suspend',
        'check_consent',
        'refresh_route',
    ];

    private const array KEYS = [
        'category',
        'status',
        'reason',
        'source',
        'observed_at',
        'source_version',
        'recheck_at',
        'action',
    ];

    /**
     * Registration assessments can include a wave. A standalone inspection
     * has no operation context, so validate the wave itself without requiring
     * a signup. Repeated categories would inflate the observation count.
     *
     * @param array<string, mixed> $body
     */
    public static function accepts(array $body, bool $inspection = false): bool
    {
        if (
            array_key_exists('mail_wave', $body)
            && ((!$inspection && ($body['action'] ?? null) !== 'auth.register')
                || !MailSeries::valid($body['mail_wave']))
        ) {
            return false;
        }

        if (array_key_exists('mail_aliases', $body) && !self::validAliases($body['mail_aliases'])) {
            return false;
        }

        if (!array_key_exists('mail_evidence', $body)) {
            return true;
        }

        $items = $body['mail_evidence'];

        if (!is_array($items) || !array_is_list($items) || count($items) > count(self::CATEGORIES)) {
            return false;
        }

        $seen = [];

        foreach ($items as $item) {
            if (!self::validObservation($item) || isset($seen[$item['category']])) {
                return false;
            }

            $seen[$item['category']] = true;
        }

        return true;
    }

    /**
     * Require a known category and status together with a reason code and source identifier.
     * Check the suggested action, source revision and observation or recheck times when
     * present. Unknown fields invalidate the record.
     */
    private static function validObservation(mixed $item): bool
    {
        if (!is_array($item) || array_diff(array_keys($item), self::KEYS)
            || !in_array($item['category'] ?? null, self::CATEGORIES, true)
            || !in_array($item['status'] ?? null, CheckResultValidator::STATUSES, true)
            || !Fields::validCode($item['reason'] ?? null)
            || !is_string($item['source'] ?? null) || !preg_match('/^[a-z_]{1,64}$/D', $item['source'])) {
            return false;
        }

        if (
            array_key_exists('action', $item)
            && !in_array($item['action'], self::ACTIONS, true)
        ) {
            return false;
        }

        if (array_key_exists('source_version', $item) && (!is_string($item['source_version'])
            || !preg_match('/^[A-Za-z0-9_-]{1,80}$/D', $item['source_version']))) {
            return false;
        }

        foreach (['observed_at', 'recheck_at'] as $field) {
            if (array_key_exists($field, $item) && !Fields::instant($item[$field])) {
                return false;
            }
        }

        return true;
    }

    /**
     * Validate the alias family version, status and aggregate counters. Check optional
     * coverage, registry revision and window data without accepting fields that could expose
     * the individual variants behind the totals.
     */
    private static function validAliases(mixed $report): bool
    {
        $counters = ['variants_10m', 'attempts_10m', 'variants_24h'];
        $statuses = [
            'unavailable',
            'normal',
            'observed',
            'proposed',
            'applied',
            'covered',
            'paused',
        ];
        $reasons = [
            'MAIL_ALIAS_SERIES', 'MAIL_ALIAS_REGISTRATION', 'MAIL_ALIAS_RESERVE', 'MAIL_ALIAS_SEND', 'MAIL_ALIAS_SOURCE',
            'MAIL_ALIAS_DISTRIBUTED', 'MAIL_ALIAS_SLOW',
        ];
        $metadata = ['version', 'status', 'reason', 'coverage', 'features', 'registry_revision'];

        if (
            !is_array($report)
            || array_diff(array_keys($report), $counters, $metadata)
            || !in_array($report['version'] ?? null, ['unavailable', 'family-v2'], true)
            || !in_array($report['status'] ?? null, $statuses, true)
            || (array_key_exists('reason', $report) && !in_array($report['reason'], $reasons, true))
        ) {
            return false;
        }

        if (
            array_key_exists('registry_revision', $report)
            && !Fields::inRange($report['registry_revision'], 1, 2_147_483_647)
        ) {
            return false;
        }

        if (
            array_key_exists('coverage', $report)
            && !in_array($report['coverage'], ['exact', 'saturated', 'deadline', 'timeout', 'error', 'missing'], true)
        ) {
            return false;
        }

        if (array_key_exists('features', $report) && !self::validWindow($report['features'])) {
            return false;
        }

        return Fields::counters($report, $counters);
    }

    /**
     * Require all measurements for one timestamped alias window. Check each count or rate
     * against its own limits. A negative velocity describes a decrease, while selected
     * counters use minus one to mark an unavailable measurement.
     */
    private static function validWindow(mixed $window): bool
    {
        $bounds = [
            'new_variants_10m' => [0, 8192],
            'previous_variants_10m' => [0, 8192],
            'session_attempts_10m' => [-1, 8192],
            'sources_10m' => [-1, 8192],
            'recipients_10m' => [-1, 8192],
            'sessions_10m' => [-1, 8192],
            'forms_10m' => [-1, 8192],
            'purposes_10m' => [-1, 8192],
            'new_share_bp' => [0, 10000],
            'velocity_bp' => [-10000, 10000],
            'session_repeat_bp' => [-1, 10000],
            'load_72h_bp' => [0, 81920000],
        ];
        if (
            !is_array($window)
            || count($window) !== count($bounds) + 2
            || ($window['version'] ?? null) !== 'alias-window-v1'
            || !Fields::instant($window['at'] ?? null)
        ) {
            return false;
        }

        foreach ($bounds as $field => [$minimum, $maximum]) {
            $value = $window[$field] ?? null;

            if (!Fields::inRange($value, $minimum, $maximum)) {
                return false;
            }
        }

        return true;
    }
}

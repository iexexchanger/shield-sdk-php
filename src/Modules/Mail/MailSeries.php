<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Mail;

/**
 * Validate a series report using bounded counters and enumerated values. Free-form
 * fields could disclose hostnames, and an advisory verification request cannot authorize
 * a final refusal.
 *
 * @internal
 */
final class MailSeries
{
    /**
     * Required measurements of the reported series. Each value is an integer from zero to
     * 1025, and every counter must be zero when the service reports no groups.
     */
    private const array COUNTERS = [
        'attempts',
        'hosts',
        'single_hosts',
        'mailboxes',
        'networks',
        'created',
        'abuse',
        'good',
        'groups',
    ];

    /**
     * The permitted explanation for each series status. Checking the pair keeps a partial
     * observation from being presented with a reason reserved for confirmed abuse.
     */
    private const array REASONS = [
        'quiet' => 'NO_SERIES',
        'missing' => 'MAIL_DOMAIN_MISSING',
        'partial' => 'MAIL_SERIES_PARTIAL',
        'observed' => 'MAIL_DOMAIN_ROTATION',
        'linked' => 'MAIL_SERIES_LINKED',
        'confirmed' => 'MAIL_SERIES_CONFIRMED',
    ];

    /**
     * Validate the report shape, individual counters and their relationships before
     * consuming the suggested action. Reject unrecognized fields even when the counters
     * appear consistent.
     */
    public static function valid(mixed $row): bool
    {
        $fields = ['version', 'id', 'status', 'scope', 'reason', 'seconds', 'proposed', ...self::COUNTERS];

        if (
            !is_array($row)
            || ($row['version'] ?? null) !== 1
            || array_diff(array_keys($row), $fields)
            || !is_string($row['status'] ?? null)
            || !isset(self::REASONS[$row['status']])
            || ($row['reason'] ?? null) !== self::REASONS[$row['status']]
            || !in_array($row['scope'] ?? null, ['unknown', 'domain', 'branch', 'zone', 'infrastructure'], true)
            || !in_array($row['seconds'] ?? null, [0, 60, 600, 3600, 86400], true)
        ) {
            return false;
        }

        foreach (self::COUNTERS as $key) {
            if (!is_int($row[$key] ?? null) || $row[$key] < 0 || $row[$key] > 1025) {
                return false;
            }
        }

        if (
            array_key_exists('proposed', $row)
            && ($row['groups'] < 2
                || !in_array($row['proposed'], ['verify_email', 'review', 'limit'], true))
        ) {
            return false;
        }

        if ($row['groups'] === 0) {
            if (
                array_key_exists('id', $row)
                || array_sum(array_intersect_key($row, array_flip(self::COUNTERS))) !== 0
            ) {
                return false;
            }

            if ($row['status'] === 'partial') {
                return $row['scope'] !== 'unknown' && $row['seconds'] > 0;
            }

            return in_array($row['status'], ['quiet', 'missing'], true)
                && $row['scope'] === 'unknown' && $row['seconds'] === 0;
        }

        return is_string($row['id'] ?? null) && preg_match('/^[a-f0-9]{32}$/D', $row['id']) === 1
            && $row['scope'] !== 'unknown' && $row['seconds'] > 0 && self::validEvidence($row)
            && $row['hosts'] > 0 && $row['single_hosts'] <= $row['hosts']
            && 2 * $row['hosts'] - $row['single_hosts'] <= $row['attempts']
            && ($row['single_hosts'] < $row['hosts'] || $row['hosts'] === $row['attempts'])
            && $row['networks'] <= $row['attempts']
            && $row['mailboxes'] > 0 && $row['mailboxes'] <= $row['attempts']
            && $row['created'] <= $row['attempts'] && $row['abuse'] <= $row['created']
            && $row['abuse'] <= $row['mailboxes'] && $row['good'] + $row['abuse'] <= $row['created'];
    }

    /**
     * Require independent abuse evidence for confirmed status. A link between registrations
     * alone may suggest email verification without justifying a stronger response.
     *
     * @param array{status: string, groups: int, good: int, abuse: int, proposed?: string, ...} $row
     */
    private static function validEvidence(array $row): bool
    {
        return match ($row['status']) {
            'observed' => $row['groups'] === 1,
            'linked' => $row['groups'] === 2 && $row['good'] === 0
                && (!isset($row['proposed']) || $row['proposed'] === 'verify_email'),
            'confirmed' => in_array($row['groups'], [2, 3], true) && $row['good'] === 0 && $row['abuse'] > 0,
            default => false,
        };
    }
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Diagnostics;

use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;
use SensitiveParameter;

/**
 * Inspect a closed monitoring interval without an API key or a network request.
 * Different issues can affect the same attempt, so counts cannot be added to estimate
 * people.
 *
 * @phpstan-type Snapshot array{
 *     schema_version: 1,
 *     inventory_complete: bool,
 *     period_start: string,
 *     period_end: string,
 *     routes: list<array{
 *         action: string, entries: int, uncovered_entries: int, attempts: int, assessed: int,
 *         local_denials: int, missing_checks: int, late_checks: int, missing_ack: int,
 *         ignored_decisions: int, completed: int, missing_outcomes: int, approved_imports: int, unknown: int
 *     }>,
 *     mail: array{
 *         sent: int, delivered: int, verified: int, bounced: int, complaints: int, missing: int,
 *         quarantined: int, sender_dns: 'pass'|'fail'|'unknown'
 *     }
 * }
 */
trait DiagnosticSnapshots
{
    /**
     * Required order of the route rows in a snapshot. Each action occupies one position even
     * during an interval with no attempts on that route.
     */
    public const array ACTIONS = [
        'auth.register',
        'exchange.create',
        'email.send',
        'auth.privilege',
    ];

    /**
     * Measurements required for each action over the closed interval. Use zero for a measured
     * absence and account for unknown outcomes in their own counter.
     */
    public const array COUNTERS = [
        'entries', 'uncovered_entries', 'attempts', 'assessed', 'local_denials',
        'missing_checks', 'late_checks', 'missing_ack', 'ignored_decisions',
        'completed', 'missing_outcomes', 'approved_imports', 'unknown',
    ];

    /**
     * Aggregate delivery measurements for the whole site. The sender DNS state accompanies
     * these counters as a separate field and is never summed with message counts.
     */
    public const array MAIL = [
        'sent',
        'delivered',
        'verified',
        'bounced',
        'complaints',
        'missing',
        'quarantined',
    ];

    /**
     * Route counters that become findings when their total across all actions is positive.
     * One attempt can contribute to several findings in the same interval.
     */
    private const array REASONS = [
        'ignored_decisions', 'missing_checks', 'late_checks', 'missing_ack',
        'missing_outcomes', 'unknown', 'uncovered_entries',
    ];

    /**
     * Validate a snapshot and collect issues affecting the reported
     * period. The result distinguishes a consistent interval with traffic
     * from an empty interval. An affected count of null marks a condition
     * such as stale data for which no attempt count is available.
     *
     * @param Snapshot $snapshot
     *
     * @return array{
     *     status: 'attention'|'consistent'|'empty',
     *     schema_version: 1,
     *     last_closed_hour: string,
     *     attempts: int,
     *     issues: list<array{reason: string, affected: int|null}>
     * }
     */
    public function inspect(#[SensitiveParameter] array $snapshot): array
    {
        if (!$this->valid($snapshot)) {
            throw new InvalidArgumentException('invalid_site_diagnostics');
        }

        $issues = [];

        if (time() - strtotime($snapshot['period_end']) > 86400) {
            $issues[] = ['reason' => 'stale', 'affected' => null];
        }

        if (! $snapshot['inventory_complete']) {
            $issues[] = ['reason' => 'inventory', 'affected' => null];
        }

        $attempts = array_sum(array_column($snapshot['routes'], 'attempts'));

        foreach (self::REASONS as $reason) {
            $count = array_sum(array_column($snapshot['routes'], $reason));

            if ($count > 0) {
                $issues[] = ['reason' => $reason, 'affected' => $count];
            }
        }

        if ($snapshot['mail']['missing'] > 0) {
            $issues[] = ['reason' => 'mail_receipts', 'affected' => $snapshot['mail']['missing']];
        }
        /*
         * An unmatched receipt can refer to an earlier interval. Report it separately from
         * missing confirmations for the current interval.
         */
        if ($snapshot['mail']['quarantined'] > 0) {
            $issues[] = ['reason' => 'mail_quarantined', 'affected' => $snapshot['mail']['quarantined']];
        }

        if ($snapshot['mail']['sender_dns'] === 'fail') {
            $issues[] = ['reason' => 'sender_dns', 'affected' => null];
        }

        return [
            'status' => $issues ? 'attention' : ($attempts ? 'consistent' : 'empty'),
            'schema_version' => $snapshot['schema_version'],
            'last_closed_hour' => $snapshot['period_end'],
            'attempts' => $attempts,
            'issues' => $issues,
        ];
    }

    /**
     * Check UTC hour boundaries for a half-open interval lasting at most seven days. The
     * closing boundary must be in the past or present and no more than 31 days old, allowing
     * a worker to correct recent closed periods.
     */
    public function validPeriod(mixed $start, mixed $end): bool
    {
        $first = self::hour($start);
        $last = self::hour($end);
        $current = microtime(true);

        return $first !== null && $last !== null && $last > $first
            && $last <= $current && $last >= $current - 31 * 86400
            && $last - $first <= 168 * 3600;
    }

    /**
     * Verify the schema, route order and counter relationships before inspection or
     * publication. Every route must account for all attempts, and recorded mail outcomes
     * must fit the number of messages sent in the interval.
     *
     * @param array<string, mixed> $snapshot
     *
     * @phpstan-assert-if-true Snapshot $snapshot
     */
    public function valid(#[SensitiveParameter] array $snapshot): bool
    {
        if (
            count($snapshot) !== 6
            || ($snapshot['schema_version'] ?? null) !== 1
            || !is_bool($snapshot['inventory_complete'] ?? null)
            || !$this->validPeriod($snapshot['period_start'] ?? null, $snapshot['period_end'] ?? null)
            || !is_array($snapshot['routes'] ?? null)
            || !array_is_list($snapshot['routes'])
            || count($snapshot['routes']) !== count(self::ACTIONS)
        ) {
            return false;
        }

        foreach (self::ACTIONS as $index => $action) {
            $row = $snapshot['routes'][$index];

            if (
                !self::counts($row, self::COUNTERS)
                || ($row['action'] ?? null) !== $action
                || $row['uncovered_entries'] > $row['entries']
                || $row['assessed'] + $row['local_denials'] + $row['missing_checks'] + $row['approved_imports'] !== $row['attempts']
                || $row['late_checks'] > $row['assessed']
                || $row['ignored_decisions'] > $row['assessed']
                || $row['missing_ack'] > $row['assessed'] + $row['local_denials']
                || $row['completed'] > $row['attempts']
                || $row['missing_outcomes'] > $row['completed']
                || $row['approved_imports'] > $row['completed']
                || $row['unknown'] > $row['attempts']
            ) {
                return false;
            }
        }

        $mail = $snapshot['mail'] ?? null;

        return self::counts($mail, self::MAIL)
            && in_array($mail['sender_dns'] ?? null, ['pass', 'fail', 'unknown'], true)
            && $mail['verified'] <= $mail['sent']
            && $mail['missing'] + max($mail['delivered'], $mail['bounced'], $mail['complaints']) <= $mail['sent'];
    }

    /**
     * Parse the canonical hourly boundary and verify that formatting returns the original
     * text. Reject invalid dates instead of accepting calendar rollover.
     */
    private static function hour(mixed $value): ?int
    {
        if (!is_string($value) || !preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:00:00Z$/D', $value)) {
            return null;
        }

        $date = DateTimeImmutable::createFromFormat('!Y-m-d\TH:i:s\Z', $value, new DateTimeZone('UTC'));

        return $date && $value === $date->format('Y-m-d\TH:i:s\Z') ? $date->getTimestamp() : null;
    }

    /**
     * Require each named counter to be an integer from zero through 100
     * million. Leave room for exactly one additional field, which the
     * caller checks as the route action or sender DNS status.
     *
     * @param list<string> $keys
     */
    private static function counts(mixed $row, array $keys): bool
    {
        if (!is_array($row) || count($row) !== count($keys) + 1) {
            return false;
        }

        foreach ($keys as $key) {
            if (!is_int($row[$key] ?? null) || $row[$key] < 0 || $row[$key] > 100000000) {
                return false;
            }
        }

        return true;
    }
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Modules\Checks\Decision;
use IEXExchanger\Shield\Modules\Checks\RiskBands;

/**
 * Validate report rows according to their actual operation. A cursor can
 * advance only after every record has satisfied its own schema.
 *
 * @internal
 */
final class ReportRows
{
    /**
     * Preserve additional measurements while checking all fields needed to
     * identify the requested grouping, campaign, attempt or time bucket.
     *
     * @param array<string, mixed> $query
     * @param array<string, mixed> $row
     */
    public static function accepts(string $method, array $query, array $row): bool
    {
        return match ($method) {
            'attempts' => self::validAttempt($row),
            'campaigns' => self::validCampaign($row),
            'breakdown' => in_array($row['kind'] ?? null, ['value', 'unknown', 'other'], true)
                && Fields::validCounter($row['count'] ?? null)
                && (!array_key_exists('values', $row) || self::validLabels($row['values'])),
            'timeseries' => self::validBucket($row, $query['include'] ?? []),
            default => true,
        };
    }

    /**
     * Each recorded attempt contributes to exactly one reporting date.
     * Validate the calendar labels independently of the worker time zone
     * and subtract each count from the remaining total to bound arithmetic.
     *
     * @param array<string, mixed> $row
     */
    public static function validCampaignDetail(array $row): bool
    {
        $daily = $row['daily'] ?? null;
        if (!self::validCampaign($row) || !is_array($daily) || array_is_list($daily)) {
            return false;
        }

        $remaining = $row['attempts'];

        foreach ($daily as $date => $count) {
            if (
                !is_string($date)
                || !preg_match('/^(\d{4})-(\d{2})-(\d{2})$/D', $date, $parts)
                || !checkdate((int) $parts[2], (int) $parts[3], (int) $parts[1])
                || !Fields::validCounter($count)
                || $count > $remaining
            ) {
                return false;
            }
            $remaining -= $count;
        }

        return $remaining === 0;
    }

    /**
     * A campaign reports the times of its first and last observations.
     * Equal timestamps are valid when a single attempt starts the campaign.
     *
     * @param array<string, mixed> $row
     */
    private static function validCampaign(array $row): bool
    {
        $from = Fields::instant($row['from'] ?? null);
        $to = Fields::instant($row['to'] ?? null);

        return Fields::validId($row['campaign_id'] ?? null)
            && Fields::validCounter($row['attempts'] ?? null)
            && (!array_key_exists('from', $row) || $from !== null)
            && (!array_key_exists('to', $row) || $to !== null)
            && ($from === null || $to === null || $from <= $to);
    }

    /**
     * Check each dimension name and label before exposing a breakdown group.
     * Aggregate groups such as unknown can omit the entire label map.
     */
    private static function validLabels(mixed $values): bool
    {
        if (!is_array($values)) {
            return false;
        }

        foreach ($values as $name => $label) {
            if (!is_string($name) || !is_string($label)) {
                return false;
            }
        }

        return true;
    }

    /**
     * The list and detail endpoints share this identity. Details also
     * require evidence and the full point breakdown, which the list omits.
     *
     * @param array<string, mixed> $row
     */
    public static function validIdentity(array $row): bool
    {
        if (
            !Fields::validId($row['assessment_id'] ?? null)
            || !Fields::validId($row['attempt_id'] ?? null)
            || !in_array($row['action'] ?? null, ['exchange.create', 'auth.register', 'email.send'], true)
            || !is_string($row['decision'] ?? null)
            || Decision::tryFrom($row['decision']) === null
            || Fields::instant($row['evaluated_at'] ?? null) === null
            || !array_key_exists('primary_category', $row)
        ) {
            return false;
        }

        $category = $row['primary_category'];

        return $category === null
            || (is_string($category) && preg_match('/^[a-z][a-z0-9._-]{0,79}$/D', $category) === 1);
    }

    /**
     * A brief has no score breakdown or list of categories. Its numerical
     * score must still fall inside the stated band, unless neither exists.
     *
     * @param array<string, mixed> $row
     */
    private static function validAttempt(array $row): bool
    {
        if (
            !self::validIdentity($row)
            || array_key_exists('risk_level', $row)
            || !array_key_exists('risk_score', $row)
            || !array_key_exists('risk_band', $row)
        ) {
            return false;
        }

        $status = $row['assessment_status'] ?? null;
        $score = $row['risk_score'];

        if ($status === 'not_assessed') {
            return $score === null && $row['risk_band'] === null;
        }

        return in_array($status, ['complete', 'partial'], true)
            && Fields::inRange($score, 0, 100)
            && RiskBands::band($score) === $row['risk_band'];
    }

    /**
     * Partial periods still have an explicit interval and complete values
     * for the requested sections. Unrequested sections may be absent.
     *
     * @param array<string, mixed> $row
     * @param list<string> $include Sections selected by the caller.
     */
    private static function validBucket(array $row, array $include): bool
    {
        $from = Fields::instant($row['from'] ?? null);
        $to = Fields::instant($row['to'] ?? null);

        return $from !== null && $to !== null && $from < $to
            && is_bool($row['partial'] ?? null)
            && SummaryValidator::accepts($row, $include);
    }
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use IEXExchanger\Shield\Core\Validation\Fields;

/**
 * Validate change ordering and checkpoint progress. The next cursor may be committed
 * only after the application has durably processed the complete page.
 *
 * @internal
 */
final class ChangeFeed
{
    /**
     * Require increasing publication versions and a checkpoint that describes the final
     * item. An idle page may keep the previous cursor.
     *
     * @param list<mixed> $items
     * @param array<string, mixed> $snapshot
     */
    public static function accepts(?string $cursor, array $items, array $snapshot): bool
    {
        /*
         * The supplied cursor was already committed. Only an idle page may keep it, and each
         * returned event must advance to a different position.
         */
        $seen = $cursor === null ? [] : [$cursor => true];
        $previous = '0';

        foreach ($items as $row) {
            if (
                !is_array($row)
                || !in_array($row['operation'] ?? null, ['assessment', 'outcome', 'feedback', 'incident', 'deleted'], true)
                || !self::advancesVersion($row['object_version'] ?? null, $previous)
                || !Fields::validId($row['assessment_id'] ?? null)
                || !QueryValidator::cursor($row['cursor'] ?? null, true)
                || isset($seen[$row['cursor']])
                || !Fields::instant($row['recorded_at'] ?? null)
            ) {
                return false;
            }

            $cursor = $row['cursor'];
            $seen[$cursor] = true;
            $previous = $row['object_version'];
        }

        return is_bool($snapshot['has_more'] ?? null)
            && (!$snapshot['has_more'] || $items !== [])
            && ($snapshot['next_cursor'] ?? null) === $cursor;
    }

    /**
     * Compare positive decimal versions by length and lexical order. This keeps adjacent
     * PostgreSQL bigint values distinct without floating-point conversion.
     */
    private static function advancesVersion(mixed $value, string $previous): bool
    {
        if (!is_string($value) || preg_match('/^[1-9][0-9]{0,18}$/D', $value) !== 1
            || (strlen($value) === 19 && strcmp($value, '9223372036854775807') > 0)) {
            return false;
        }

        /*
         * Publication sequences may have gaps and exceed JavaScript integer precision. Compare
         * canonical decimal strings without floating-point conversions.
         */
        return strlen($value) > strlen($previous)
            || (strlen($value) === strlen($previous) && strcmp($value, $previous) > 0);
    }
}

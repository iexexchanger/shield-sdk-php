<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Modules\Checks\RiskBands;

/**
 * Validate the advertised reporting capabilities against the contract.
 * An unpublished policy has no version and may have an empty rule list.
 *
 * @internal
 */
final class CatalogValidator
{
    /**
     * The allowed methods depend on the reporting key. Check their shape
     * without requiring the key to grant access to any particular method.
     *
     * @param array<string, mixed> $catalog
     */
    public static function accepts(array $catalog): bool
    {
        foreach (['methods', 'dimensions', 'sections', 'assessment_statuses'] as $field) {
            $values = $catalog[$field] ?? null;
            if (!Fields::validList($values, Fields::validText(...)) || array_unique($values) !== $values) {
                return false;
            }
        }

        $statuses = $catalog['assessment_statuses'];

        return count($statuses) === 3
            && array_diff($statuses, ['complete', 'partial', 'not_assessed']) === []
            && Fields::inRange($catalog['max_page_size'] ?? null, 1, QueryValidator::MAX_PAGE_SIZE)
            && Fields::inRange($catalog['max_group_by'] ?? null, 1, QueryValidator::MAX_GROUP_BY)
            && Fields::validCounter($catalog['snapshot_seconds'] ?? null)
            && is_array($catalog['limits'] ?? null)
            && !array_is_list($catalog['limits'])
            && Fields::counters($catalog['limits'], array_keys($catalog['limits']))
            && is_array($catalog['max_days'] ?? null)
            && !array_is_list($catalog['max_days'])
            && Fields::counters($catalog['max_days'], array_keys($catalog['max_days']))
            && Fields::validList(
                $catalog['unit'] ?? null,
                static fn (mixed $unit): bool => in_array($unit, ['attempt', 'assessment'], true),
            )
            && Fields::validList(
                $catalog['basis'] ?? null,
                static fn (mixed $basis): bool => in_array($basis, ['initial', 'all'], true),
            )
            && self::validPolicy($catalog)
            && ($catalog['scale_version'] ?? null) === 'bands-1'
            && self::validBands($catalog['risk_bands'] ?? null);
    }

    /**
     * An active policy identifies the moment it took effect and the score
     * at which a review is requested. The API may omit these fields before
     * the first publication, but an explicit null version remains required.
     *
     * @param array<string, mixed> $catalog
     */
    private static function validPolicy(array $catalog): bool
    {
        if (!array_key_exists('policy_version', $catalog)) {
            return false;
        }

        if ($catalog['policy_version'] !== null && (
            !Fields::validCounter($catalog['policy_version'], 1)
            || !isset($catalog['effective_from'], $catalog['review_at'])
        )) {
            return false;
        }

        return Fields::optional($catalog, ['review_at'], is_int(...))
            && Fields::optional($catalog, ['effective_from'], self::validInstant(...))
            && Fields::validList($catalog['criteria'] ?? null, self::validCriterion(...));
    }

    /**
     * Effective dates and exception deadlines share the same wire format.
     * Reject a malformed timestamp even if a policy is currently inactive.
     */
    private static function validInstant(mixed $value): bool
    {
        return Fields::instant($value) !== null;
    }

    /**
     * Each criterion describes the signal and the action it affects.
     * Optional exception and timing fields remain available to consumers
     * even when the SDK has no local rule for the signal.
     */
    private static function validCriterion(mixed $criterion): bool
    {
        if (!is_array($criterion)) {
            return false;
        }

        foreach (['action', 'signal', 'category', 'unit', 'effect'] as $field) {
            if (!Fields::validText($criterion[$field] ?? null)) {
                return false;
            }
        }

        return Fields::validList($criterion['requires'] ?? null, Fields::validText(...))
            && is_bool($criterion['enabled'] ?? null)
            && is_bool($criterion['excepted'] ?? null)
            && is_int($criterion['threshold'] ?? null)
            && is_int($criterion['points'] ?? null)
            && Fields::optional($criterion, ['unknown_effect'], Fields::validText(...))
            && Fields::optional($criterion, ['pause_seconds', 'window_seconds'], Fields::validCounter(...))
            && Fields::optional($criterion, ['exception_until'], self::validInstant(...));
    }

    /**
     * Accept any order, but require every published interval exactly once.
     * Compare both endpoints to the live scale and account for every score
     * so a shortened interval cannot leave a gap between adjacent bands.
     */
    private static function validBands(mixed $bands): bool
    {
        if (!is_array($bands) || !array_is_list($bands) || count($bands) !== count(RiskBands::CODES)) {
            return false;
        }

        $seen = [];
        $covered = 0;

        foreach ($bands as $band) {
            $code = $band['code'] ?? null;
            $min = $band['min'] ?? null;
            $max = $band['max'] ?? null;

            if (
                !is_string($code)
                || isset($seen[$code])
                || !Fields::inRange($min, 0, 100)
                || !Fields::inRange($max, $min, 100)
                || RiskBands::band($min) !== $code
                || RiskBands::band($max) !== $code
            ) {
                return false;
            }

            $seen[$code] = true;
            $covered += $max - $min + 1;
        }

        return $covered === 101;
    }
}

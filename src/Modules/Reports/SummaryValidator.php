<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Modules\Checks\RiskBands;

/**
 * Reconcile aggregate counts and reported coverage without mixing incomplete assessments
 * into the distribution of measured risks.
 *
 * @internal
 */
final class SummaryValidator
{
    /**
     * Allowed explanations for an unavailable coverage fraction. The service must omit the
     * numerical result when it supplies one of these reasons.
     */
    private const array RATIO_REASONS = [
        'missing_windows',
        'partial_window',
        'incomplete_windows',
        'inconsistent_windows',
        'zero_denominator',
        'incomparable_filter',
        'incomparable_unit',
    ];

    /**
     * Optional counts supplied by integration windows. Each is validated independently
     * because historical reports may include only some measurements.
     */
    private const array COVERAGE_COUNTERS = [
        'windows',
        'submitted',
        'technical_errors',
        'retries',
        'reconciled_eligible',
        'reconciled_assessed',
        'outside_windows',
    ];

    /**
     * A time bucket may contain only the requested sections. Validate every
     * section returned, even when the server includes more than requested.
     * Reconcile coverage and risk only when both were actually measured.
     *
     * @param array<string, mixed> $summary
     * @param list<string> $include Empty selections request the full summary.
     */
    public static function accepts(array $summary, array $include = []): bool
    {
        $required = $include ?: QueryValidator::SECTIONS;
        if (array_diff($required, array_keys($summary)) !== []) {
            return false;
        }

        foreach (QueryValidator::SECTIONS as $section) {
            if (!array_key_exists($section, $summary)) {
                continue;
            }

            $data = $summary[$section];

            if (!is_array($data)) {
                return false;
            }

            $valid = match ($section) {
                'coverage' => self::validCoverage($data),
                'risk_bands' => Fields::counters($data, RiskBands::CODES),
                'application' => self::validApplication($data),
                'outcomes' => self::validOutcomes($data),
            };

            if (!$valid) {
                return false;
            }
        }

        if (!isset($summary['risk_bands'])) {
            return true;
        }

        $sum = 0;

        foreach (RiskBands::CODES as $band) {
            $sum += $summary['risk_bands'][$band];
        }

        /*
         * A histogram can be requested without coverage. Preserve the exact
         * cross-runtime integer range even when no assessed count is available
         * to reveal an overflow in the sum of individually valid bands.
         */
        return Fields::validCounter($sum)
            && (!isset($summary['coverage']) || $summary['coverage']['assessed'] === $sum);
    }

    /**
     * A decision still awaiting acknowledgement cannot appear among confirmed
     * decisions. Count differing outcomes only within the confirmed group.
     *
     * @param array<string, mixed> $application
     */
    private static function validApplication(array $application): bool
    {
        return Fields::counters($application, ['expected', 'confirmed', 'pending', 'different_among_confirmed'])
            && Fields::optional($application, ['observed'], Fields::validCounter(...))
            && $application['expected'] === $application['confirmed'] + $application['pending']
            && $application['confirmed'] >= $application['different_among_confirmed'];
    }

    /**
     * The count of known outcomes is optional. When present it must include
     * every case already classified as confirmed abuse.
     *
     * @param array<string, mixed> $outcomes
     */
    private static function validOutcomes(array $outcomes): bool
    {
        return Fields::counters($outcomes, ['confirmed_abuse'])
            && Fields::validText($outcomes['status'] ?? null)
            && (!array_key_exists('known', $outcomes)
                || Fields::validCounter($outcomes['known'], $outcomes['confirmed_abuse']));
    }

    /**
     * Preserve the distinction between unavailable coverage and a measured ratio of zero.
     * Check the associated counts before accepting the ratio.
     *
     * @param array<string, mixed> $coverage
     */
    private static function validCoverage(array $coverage): bool
    {
        if (
            !Fields::counters($coverage, ['assessed', 'not_assessed', 'partial', 'complete'])
            || $coverage['assessed'] !== $coverage['complete'] + $coverage['partial']
            || !array_key_exists('eligible', $coverage)
            || !array_key_exists('ratio', $coverage)
            || !Fields::optional($coverage, self::COVERAGE_COUNTERS, Fields::validCounter(...))
        ) {
            return false;
        }

        $eligible = $coverage['eligible'];
        $ratio = $coverage['ratio'];

        if (
            array_key_exists('ratio_reason', $coverage)
            && (!in_array($coverage['ratio_reason'], self::RATIO_REASONS, true) || $ratio !== null)
        ) {
            return false;
        }

        if (
            array_key_exists('inconsistent', $coverage)
            && (!is_bool($coverage['inconsistent']) || ($coverage['inconsistent'] && $ratio !== null))
        ) {
            return false;
        }

        /*
         * Partial windows can expose fewer matches than the total assessed.
         * An outside-window assessment never increases the matched count.
         */
        $matched = $coverage['reconciled_assessed'] ?? $coverage['assessed'];

        if ($matched > $coverage['assessed']) {
            return false;
        }

        if ($eligible === null) {
            return $ratio === null;
        }

        if (
            !Fields::validCounter($eligible)
            || $matched !== $coverage['assessed']
            || $matched > $eligible
            || ($coverage['outside_windows'] ?? 0) !== 0
            || ($coverage['reconciled_eligible'] ?? $eligible) !== $eligible
        ) {
            return false;
        }

        if ($eligible === 0) {
            return $ratio === null;
        }

        /*
         * The server divides matched assessments by eligible submissions
         * only when every window is accounted for. Compare the unrounded
         * quotient before any formatting for display.
         */
        return (is_float($ratio) || is_int($ratio))
            && (float) $ratio === (float) $matched / $eligible;
    }
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Modules\Checks\Result\RiskBreakdown;

/**
 * Keep the seven bands and the checks for the bands-1 scale together. Both local score
 * display and receipt validation use the same thresholds so a worker cannot silently accept
 * a different classification.
 */
final class RiskBands
{
    public const array CODES = ['R0', 'R1', 'R2', 'R3', 'R4', 'R5', 'R6'];

    /**
     * Return the band containing the measured score, including the upper endpoint of each
     * interval. Reject scores outside zero through 100 before selecting a band so invalid
     * input cannot appear as a low or high measurement.
     *
     * @return 'R0'|'R1'|'R2'|'R3'|'R4'|'R5'|'R6'
     */
    public static function band(int $score): string
    {
        return match (true) {
            $score < 0, $score > 100 => throw new \InvalidArgumentException('invalid_risk_score'),
            $score <= 9 => 'R0',
            $score <= 29 => 'R1',
            $score <= 44 => 'R2',
            $score <= 59 => 'R3',
            $score <= 69 => 'R4',
            $score <= 84 => 'R5',
            default => 'R6',
        };
    }

    /**
     * Project the four contributions after valid() has reconciled them
     * with the score. Historical snapshots and live assessments use the
     * same conversion so an unassessed response stays unmeasured in both.
     *
     * @param array{email: int, network: int, behavior: int, history: int}|null $parts
     */
    public static function breakdown(?array $parts): ?RiskBreakdown
    {
        if ($parts === null) {
            return null;
        }

        return new RiskBreakdown(
            email: $parts['email'],
            network: $parts['network'],
            behavior: $parts['behavior'],
            history: $parts['history'],
        );
    }

    /**
     * Check that category codes are unique and that any primary category appears in the
     * list. An unassessed response must carry null score and band fields. A complete or
     * partial assessment must report the band calculated from its score.
     *
     * @param array<string, mixed> $body
     */
    public static function valid(array $body): bool
    {
        if (array_key_exists('risk_level', $body) || !self::validBreakdown($body)) {
            return false;
        }

        $categories = $body['categories'] ?? null;

        if (
            ($body['scale_version'] ?? null) !== 'bands-1'
            || !is_array($categories)
            || !array_is_list($categories)
        ) {
            return false;
        }

        $seen = [];

        foreach ($categories as $category) {
            if (!is_string($category) || !preg_match('/^[a-z][a-z0-9._-]{0,79}$/D', $category) || isset($seen[$category])) {
                return false;
            }
            $seen[$category] = true;
        }

        if (
            array_key_exists('primary_category', $body)
            && !in_array($body['primary_category'], $categories, true)
        ) {
            return false;
        }

        $status = $body['assessment_status'] ?? null;

        if ($status === 'not_assessed') {
            return array_key_exists('risk_band', $body) && $body['risk_band'] === null
                && array_key_exists('risk_score', $body) && $body['risk_score'] === null;
        }

        $score = $body['risk_score'] ?? null;

        return in_array($status, ['complete', 'partial'], true)
            && is_int($score) && $score >= 0 && $score <= 100
            && ($body['risk_band'] ?? null) === self::band($score);
    }

    /**
     * Require an explicit null breakdown for an unassessed operation. Otherwise read all
     * four dimensions as integers between zero and 100, add their points and cap the total
     * at 100 before comparing it with the reported score.
     *
     * @param array<string, mixed> $report
     */
    private static function validBreakdown(array $report): bool
    {
        if (($report['assessment_status'] ?? null) === 'not_assessed') {
            return array_key_exists('risk', $report) && $report['risk'] === null;
        }

        $parts = $report['risk'] ?? null;

        if (!is_array($parts) || count($parts) !== 4) {
            return false;
        }

        $sum = 0;

        foreach (['email', 'network', 'behavior', 'history'] as $name) {
            $points = $parts[$name] ?? null;

            if (!is_int($points) || $points < 0 || $points > 100) {
                return false;
            }
            $sum += $points;
        }

        $score = min(100, $sum);

        return ($report['risk_score'] ?? null) === $score;
    }
}

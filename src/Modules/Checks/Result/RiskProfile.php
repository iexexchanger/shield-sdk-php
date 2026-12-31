<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks\Result;

/**
 * Interprets a score using the scale published with this assessment.
 * A score of zero was measured. A null score means the server could
 * not assess risk and must be excluded from low-risk totals.
 *
 * @see RiskBreakdown
 */
final readonly class RiskProfile
{
    /**
     * Preserve the category order and confidence supplied by the service.
     * The decoder verifies the band and the sum of the contributions before
     * creating this record. Consumers should display the returned band.
     *
     * @param 'complete'|'partial'|'not_assessed' $status Coverage of applicable checks.
     * @param 'low'|'medium'|'high' $confidence Confidence in the available evidence.
     * @param string $scaleVersion Identifier of the band boundaries in use.
     * @param int<0, 100>|null $score Capped score, absent for an unassessed step.
     * @param string|null $band Band on this scale when a score is available.
     * @param RiskBreakdown|null $breakdown Uncapped contributions by signal family.
     * @param list<string> $categories Stable labels for reporting and analysis.
     * @param string|null $primaryCategory Dominant category when the server chose one.
     */
    public function __construct(
        public string $status,
        public string $confidence,
        public string $scaleVersion,
        public ?int $score,
        public ?string $band,
        public ?RiskBreakdown $breakdown,
        public array $categories,
        public ?string $primaryCategory,
    ) {
    }
}

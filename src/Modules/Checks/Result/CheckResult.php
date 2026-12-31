<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks\Result;

use DateTimeImmutable;

/**
 * One measured or skipped check in its original display order.
 *
 * A check can match without controlling the final decision. Use its status
 * and measurements for explanations, and the verdict for enforcement.
 *
 * @see Inspection
 * @see AssessmentEvidence
 */
final readonly class CheckResult
{
    /**
     * Preserve optional measurements and source metadata individually.
     * A missing counter means the service supplied no measurement. A zero
     * counter is an observation and should remain visible in a report.
     *
     * @param string $id Stable identifier for the individual check.
     * @param string $status Evaluation state, including unavailable and disabled.
     * @param string $reason Machine-readable explanation of the observation.
     * @param string $effect Contribution assigned by the policy.
     * @param string $message Localized description for the operator.
     * @param string|null $confidence Strength of this individual observation.
     * @param string|null $source Dataset or provider used by the check.
     * @param string|null $sourceVersion Version of the dataset at evaluation.
     * @param DateTimeImmutable|null $sourceUpdatedAt Last refresh of the source.
     * @param string|null $suggestedDomain Possible correction for a mistyped domain.
     * @param int|null $threshold Policy boundary for a measured count.
     * @param int|null $observed Count compared with the threshold.
     * @param int|null $points Contribution to the uncapped risk score.
     * @param int|null $windowSeconds Length of the observation window in seconds.
     * @param int|null $pauseSeconds Suggested pause for this check in seconds.
     */
    public function __construct(
        public string $id,
        public string $status,
        public string $reason,
        public string $effect,
        public string $message,
        public ?string $confidence,
        public ?string $source,
        public ?string $sourceVersion,
        public ?DateTimeImmutable $sourceUpdatedAt,
        public ?string $suggestedDomain,
        public ?int $threshold,
        public ?int $observed,
        public ?int $points,
        public ?int $windowSeconds,
        public ?int $pauseSeconds,
    ) {
    }
}

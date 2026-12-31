<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports\Result;

use SensitiveParameter;

/**
 * Explain how many attempts had enough evidence to receive a score and whether the service
 * could reconcile those assessments with reported integration windows.
 */
final readonly class CoverageMetrics
{
    /**
     * Preserve counts independently of the ratio. A worker can have individual measurements
     * even when the reporting windows do not establish a reliable denominator.
     */
    private function __construct(
        /**
         * Number of eligible submissions in comparable windows. Null indicates that no
         * reliable denominator was available for the period.
         */
        public ?int $eligible,

        /**
         * Total number of scored records in the selection. This count includes both
         * complete assessments and those with partial evidence.
         */
        public int $assessed,

        /**
         * Records for which no score could be established. These observations are excluded
         * from the histogram of measured risks.
         */
        public int $notAssessed,

        /**
         * Scored records with complete evidence. Combine this with the partial count to
         * reconcile the total number of assessed records.
         */
        public int $complete,

        /**
         * Scored records with incomplete evidence. Their scores still contribute to the
         * band distribution for this period.
         */
        public int $partial,

        /**
         * Fraction of eligible submissions covered, on a scale from zero to one. A null
         * ratio means the service could not compute this comparison.
         */
        public ?float $ratio,

        /**
         * Reason the service withheld a coverage ratio. Null means no reason was supplied,
         * including when the ratio is available.
         */
        public ?string $ratioReason,

        /**
         * Whether reported windows conflict with recorded assessments. A null flag means
         * the service supplied no consistency assessment.
         */
        public ?bool $inconsistent,

        /**
         * Number of windows used for reconciliation. Null indicates the absence of window
         * telemetry for this report.
         */
        public ?int $windows,

        /**
         * Submissions reported by the integration across its windows. A null value leaves
         * the number of submissions unknown.
         */
        public ?int $submitted,

        /**
         * Technical errors reported by the application for these windows. Null marks
         * missing telemetry and cannot establish an error-free period.
         */
        public ?int $technicalErrors,

        /**
         * Additional transmissions recorded in the application's windows. Null means no
         * retry measurement was provided.
         */
        public ?int $retries,

        /**
         * Eligible submissions linked to covered windows. Null means the report omitted
         * this intermediate reconciliation count.
         */
        public ?int $reconciledEligible,

        /**
         * Assessments matched to the eligible windows. When this count is absent the
         * coverage calculation can use the total assessed count.
         */
        public ?int $reconciledAssessed,

        /**
         * Assessments falling outside the integration windows. Null means the report has no
         * separate count for this condition.
         */
        public ?int $outsideWindows,
    ) {
    }

    /**
     * Capture the validated coverage totals and reconciliation evidence. Keep absent window
     * counters distinct from measured zeroes for historical periods and filtered reports.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            eligible: $data['eligible'] ?? null,
            assessed: $data['assessed'],
            notAssessed: $data['not_assessed'],
            complete: $data['complete'],
            partial: $data['partial'],
            ratio: $data['ratio'] ?? null,
            ratioReason: $data['ratio_reason'] ?? null,
            inconsistent: $data['inconsistent'] ?? null,
            windows: $data['windows'] ?? null,
            submitted: $data['submitted'] ?? null,
            technicalErrors: $data['technical_errors'] ?? null,
            retries: $data['retries'] ?? null,
            reconciledEligible: $data['reconciled_eligible'] ?? null,
            reconciledAssessed: $data['reconciled_assessed'] ?? null,
            outsideWindows: $data['outside_windows'] ?? null,
        );
    }
}

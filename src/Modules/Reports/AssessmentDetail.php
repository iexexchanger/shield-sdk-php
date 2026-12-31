<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use DateTimeImmutable;
use IEXExchanger\Shield\Modules\Checks\Decision;
use IEXExchanger\Shield\Modules\Checks\Result\RiskBreakdown;
use IEXExchanger\Shield\Modules\Checks\RiskBands;
use IEXExchanger\Shield\Modules\Reports\Result\DataQuality;
use IEXExchanger\Shield\Modules\Reports\Result\TimelineEvent;
use SensitiveParameter;

/**
 * Inspect a historical assessment together with the quality of its evidence and the
 * timeline of its attempt. The timeline can include actions from other steps and later
 * operator annotations.
 */
final readonly class AssessmentDetail
{
    /**
     * Keep the measured score, contributing dimensions and historical decision together.
     * Only the timeline describes the actions that the application subsequently reported.
     *
     * @param list<string> $categories
     * @param list<TimelineEvent> $timeline
     * @param list<array<string, mixed>> $evidence
     * @param list<array<string, mixed>> $relatedSteps
     */
    private function __construct(
        /**
         * Observation cutoff for the historical record. Events published later are absent
         * even if their business timestamps precede the cutoff.
         */
        public ReportSnapshot $snapshot,

        /**
         * Verified identifier requested by the caller. Match this value against individual
         * timeline entries before attributing a business action to this step.
         */
        public string $assessmentId,

        /**
         * Attempt shared by the selected decision and any related steps. This identifier
         * groups records across verification and review.
         */
        public string $attemptId,

        /**
         * Operation evaluated for the attempt. The historical record retains the action
         * selected when the application submitted the request.
         */
        public string $action,

        /**
         * Decision returned for the requested assessment. An acknowledgement may report a
         * different applied action in the timeline.
         */
        public Decision $decision,

        /**
         * Instant when this step was evaluated. Use it as the reference time when
         * explaining the availability of its evidence.
         */
        public DateTimeImmutable $evaluatedAt,

        /**
         * Localized explanation returned for the historical assessment. Use the decision
         * and identifiers for application logic.
         */
        public string $message,

        /**
         * Whether evidence was complete, partial or insufficient for a score. A partial
         * assessment can still have measured risk points.
         */
        public string $assessmentStatus,

        /**
         * Total risk points capped at 100. An unassessed record carries null so it cannot
         * be mistaken for a measured zero.
         */
        public ?int $riskScore,

        /**
         * Band assigned under this assessment's score scale. A null value accompanies an
         * unassessed record.
         */
        public ?string $riskBand,

        /**
         * Revision of the band scale used to classify the recorded score. Use the matching
         * scale when displaying historical results.
         */
        public string $scaleVersion,

        /**
         * Individual contributions before capping the total. The complete breakdown is null
         * when this step was unassessed.
         */
        public ?RiskBreakdown $risk,

        /**
         * Category identified as the main contributor to the recorded risk. Null indicates
         * that no primary contributor was identified.
         */
        public ?string $primaryCategory,

        /**
         * Ordered category codes attached to the decision. Keep new codes intact when a
         * locally installed label dictionary is older.
         */
        public array $categories,

        /**
         * Availability, missing observations and conflict indicators measured when this
         * step ran. They explain why a score can be partial.
         */
        public DataQuality $dataQuality,

        /**
         * Events for the complete attempt in the order supplied by the service. Each entry
         * preserves its own optional assessment identifier.
         */
        public array $timeline,

        /**
         * Signal records with source-specific fields. The reporting contract leaves their
         * contents open so a newer service can introduce additional measurements.
         */
        public array $evidence,

        /**
         * Other step records returned for this attempt. The contract allows each record to
         * include its own evidence and additional diagnostic fields.
         */
        public array $relatedSteps,
    ) {
    }

    /**
     * Convert the requested record after identity and risk reconciliation. Use the same
     * point breakdown as live assessments and retain the order of all related observations.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            snapshot: ReportSnapshot::fromValidated($data),
            assessmentId: $data['assessment_id'],
            attemptId: $data['attempt_id'],
            action: $data['action'],
            decision: Decision::from($data['decision']),
            evaluatedAt: new DateTimeImmutable($data['evaluated_at']),
            message: $data['message'],
            assessmentStatus: $data['assessment_status'],
            riskScore: $data['risk_score'] ?? null,
            riskBand: $data['risk_band'] ?? null,
            scaleVersion: $data['scale_version'],
            risk: RiskBands::breakdown($data['risk']),
            primaryCategory: $data['primary_category'] ?? null,
            categories: $data['categories'],
            dataQuality: DataQuality::fromValidated($data['data_quality']),
            timeline: array_map(TimelineEvent::fromValidated(...), array_values($data['timeline'])),
            evidence: $data['evidence'],
            relatedSteps: $data['related_steps'],
        );
    }
}

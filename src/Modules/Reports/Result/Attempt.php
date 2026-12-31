<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports\Result;

use DateTimeImmutable;
use IEXExchanger\Shield\Modules\Checks\Decision;
use SensitiveParameter;

/**
 * Describe a historical check in an attempt list. The recorded
 * decision identifies what Shield recommended at evaluation time
 * and carries no authority to execute the action again.
 */
final readonly class Attempt
{
    /**
     * Keep assessment and attempt identifiers separate. A follow-up assessment may share
     * its attempt with an earlier decision while receiving its own assessment identifier.
     */
    private function __construct(
        /**
         * Identifier of the decision represented by this row. Use it to retrieve the
         * detailed evidence and timeline from the same connection.
         */
        public string $assessmentId,

        /**
         * Business attempt to which the assessment belongs. Several decisions may share
         * this value when verification or review introduces a follow-up step.
         */
        public string $attemptId,

        /**
         * Protected operation selected by the application. This field distinguishes
         * registration, exchange creation and outgoing mail.
         */
        public string $action,

        /**
         * Recommendation issued for this historical step. The site can later report a
         * different action in its acknowledgement.
         */
        public Decision $decision,

        /**
         * Time when Shield evaluated the submitted signals. This can precede the time a
         * related outcome became visible in reporting.
         */
        public DateTimeImmutable $evaluatedAt,

        /**
         * Completeness of the recorded measurement. A partial measurement can carry a score
         * despite some unavailable evidence.
         */
        public string $assessmentStatus,

        /**
         * Measured score from zero through 100. A null score identifies an unassessed
         * attempt and keeps it outside the measured distribution.
         */
        public ?int $riskScore,

        /**
         * Published band for the measured score. Null leaves the attempt unclassified when
         * the reporting service supplied no score.
         */
        public ?string $riskBand,

        /**
         * Leading category selected from the contributing signals. Null means no primary
         * category was recorded for this assessment.
         */
        public ?string $primaryCategory,
    ) {
    }

    /**
     * Map the validated list entry to a decision and its reported risk state. Preserve the
     * two null score fields of an unassessed record.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            assessmentId: $data['assessment_id'],
            attemptId: $data['attempt_id'],
            action: $data['action'],
            decision: Decision::from($data['decision']),
            evaluatedAt: new DateTimeImmutable($data['evaluated_at']),
            assessmentStatus: $data['assessment_status'],
            riskScore: $data['risk_score'] ?? null,
            riskBand: $data['risk_band'] ?? null,
            primaryCategory: $data['primary_category'] ?? null,
        );
    }
}

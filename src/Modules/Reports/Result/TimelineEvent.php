<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports\Result;

use DateTimeImmutable;
use IEXExchanger\Shield\Modules\Checks\Decision;
use SensitiveParameter;

/**
 * Represent a single business event or operator annotation within an attempt timeline. Its
 * assessment reference can identify a different step from the requested assessment.
 */
final readonly class TimelineEvent
{
    /**
     * Retain event and ingestion timestamps independently. In a delayed delivery, the time
     * the business action occurred can precede the time Shield learned about it.
     */
    private function __construct(
        /**
         * Event or annotation kind recorded by the producer. It distinguishes an applied
         * decision from later feedback on the attempt.
         */
        public string $type,

        /**
         * Instant at which the event occurred according to its producer. Use this when
         * reconstructing the business sequence.
         */
        public DateTimeImmutable $at,

        /**
         * Instant at which the service recorded the event. Delivery delays can put this
         * timestamp in a later reporting interval.
         */
        public DateTimeImmutable $recordedAt,

        /**
         * Step to which the producer attributed the event. A null identifier allows an
         * operator annotation to describe the attempt as a whole.
         */
        public ?string $assessmentId,

        /**
         * Producer responsible for the observation. Null indicates that the event carries
         * no separate source attribution.
         */
        public ?string $source,

        /**
         * Application action confirmed by this event. Null means the entry carries no
         * decision acknowledgement, as with later feedback.
         */
        public ?Decision $appliedDecision,
    ) {
    }

    /**
     * Convert a verified timeline entry while preserving explicit
     * nulls for missing attribution. A recorded application
     * decision uses the same vocabulary as a live assessment.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            type: $data['type'],
            at: new DateTimeImmutable($data['at']),
            recordedAt: new DateTimeImmutable($data['recorded_at']),
            assessmentId: $data['assessment_id'] ?? null,
            source: $data['source'] ?? null,
            appliedDecision: isset($data['applied_decision']) ? Decision::from($data['applied_decision']) : null,
        );
    }
}

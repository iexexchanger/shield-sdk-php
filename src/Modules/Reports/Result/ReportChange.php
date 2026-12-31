<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports\Result;

use DateTimeImmutable;
use SensitiveParameter;

/**
 * Identify one publication in the incremental synchronization feed. The sequence orders
 * changes within the connection and can have gaps between consecutive publications.
 */
final readonly class ReportChange
{
    /**
     * Keep the opaque cursor and decimal version together. A consumer can compare stored
     * versions without converting a database bigint into a floating point number.
     */
    private function __construct(
        /**
         * Publication kind such as assessment, feedback or deletion. A deletion tells the
         * consumer to remove the corresponding local record.
         */
        public string $operation,

        /**
         * Assessment affected by this publication. Multiple changes can refer to the same
         * assessment during its lifetime.
         */
        public string $assessmentId,

        /**
         * Positive decimal version kept as text to preserve every digit through the signed
         * 64-bit maximum. Numeric coercion can lose ordering.
         */
        public string $objectVersion,

        /**
         * Opaque position immediately after this publication. Commit it only once the
         * corresponding change is durably applied.
         */
        public string $cursor,

        /**
         * Time when the reporting service recorded the change. The underlying business
         * event might have occurred earlier.
         */
        public DateTimeImmutable $recordedAt,
    ) {
    }

    /**
     * Preserve the exact version string and publication time supplied by the service.
     * Ordering and duplicate cursor checks have already run on the complete page.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            operation: $data['operation'],
            assessmentId: $data['assessment_id'],
            objectVersion: $data['object_version'],
            cursor: $data['cursor'],
            recordedAt: new DateTimeImmutable($data['recorded_at']),
        );
    }
}

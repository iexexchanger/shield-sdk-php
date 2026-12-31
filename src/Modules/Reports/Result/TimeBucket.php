<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports\Result;

use DateTimeImmutable;
use SensitiveParameter;

/**
 * Represent a single calendar bucket in a time series. Variable interval lengths are
 * possible around daylight saving transitions, so retain the published boundaries.
 */
final readonly class TimeBucket
{
    /**
     * Keep the coverage interval separate from the time at which the page was read. A
     * partial interval can have valid measurements even before the bucket closes.
     */
    private function __construct(
        /**
         * Inclusive instant at which this bucket starts. Use the supplied offset when
         * presenting local calendar boundaries.
         */
        public DateTimeImmutable $from,

        /**
         * Exclusive end of this bucket. An event exactly at that instant belongs to the
         * following interval when present.
         */
        public DateTimeImmutable $to,

        /**
         * Whether the bucket extends beyond the current observation time. Its totals can
         * increase in a future snapshot of the same range.
         */
        public bool $partial,

        /**
         * Selected sections for this bucket. Each omitted section remains null even if a
         * neighboring bucket contains measurements.
         */
        public PeriodMetrics $metrics,
    ) {
    }

    /**
     * Parse the bucket boundaries and map the requested metric sections without populating
     * absent projections with default values.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            from: new DateTimeImmutable($data['from']),
            to: new DateTimeImmutable($data['to']),
            partial: $data['partial'],
            metrics: PeriodMetrics::fromValidated($data),
        );
    }
}

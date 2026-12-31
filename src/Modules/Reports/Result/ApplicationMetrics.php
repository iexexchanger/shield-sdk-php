<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports\Result;

use SensitiveParameter;

/**
 * Track whether the application confirmed the decisions that
 * required acknowledgement. Delayed confirmations and differences
 * between proposed and applied actions have different meanings.
 */
final readonly class ApplicationMetrics
{
    /**
     * Keep pending and confirmed counts separate. Only a confirmed action can establish
     * that the application chose a different decision.
     */
    private function __construct(
        /**
         * Number of decisions due for acknowledgement at the snapshot cutoff. The service
         * excludes decisions that are still within their grace period.
         */
        public int $expected,

        /**
         * Decisions for which the site reported an applied action. This count also includes
         * confirmed differences from the recommendation.
         */
        public int $confirmed,

        /**
         * Expected decisions with no recorded confirmation yet. A later snapshot can
         * resolve these cases when delayed outcomes arrive.
         */
        public int $pending,

        /**
         * Confirmed applications that differ from the recommended decision. Compare this
         * subset with confirmed acknowledgements only.
         */
        public int $differentAmongConfirmed,

        /**
         * Decisions evaluated in shadow mode require no acknowledgement.
         * Keep an omitted measurement distinct from a period with zero observations.
         */
        public ?int $observed,
    ) {
    }

    /**
     * Read the reconciled acknowledgement totals for one period. The validator already
     * checked that confirmed and pending account for every expected decision.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            expected: $data['expected'],
            confirmed: $data['confirmed'],
            pending: $data['pending'],
            differentAmongConfirmed: $data['different_among_confirmed'],
            observed: $data['observed'] ?? null,
        );
    }
}

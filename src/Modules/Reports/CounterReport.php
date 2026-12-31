<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use SensitiveParameter;

/**
 * Represent an aggregate report whose measurements are named counters. The report name
 * determines the vocabulary, including dotted event names for exchange activity.
 */
final readonly class CounterReport
{
    /**
     * Associate the counters with their report and snapshot. Callers can iterate the
     * selected measurements without accidentally adding unrelated metadata to a total.
     *
     * @param array<string, int> $counters
     */
    private function __construct(
        /**
         * Observation metadata shared by every measurement in this response. Use the cutoff
         * when comparing periods that receive delayed events.
         */
        public ReportSnapshot $snapshot,

        /**
         * Name of the aggregate operation. This identifies whether the counters describe
         * registrations, delivery, network activity, orders or effectiveness.
         */
        public string $report,

        /**
         * Validated nonnegative totals keyed by their protocol names. Preserve names such
         * as exchange.created so the corresponding business event remains identifiable.
         */
        public array $counters,
    ) {
    }

    /**
     * Select the same required counters checked by the report validator. Additional server
     * measurements remain available through the original snapshot for reconciliation.
     *
     * @param array<string, mixed> $data
     * @param string $report Aggregate operation selected by the module.
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data, string $report): self
    {
        return new self(
            snapshot: ReportSnapshot::fromValidated($data),
            report: $report,
            counters: array_intersect_key($data, array_flip(SnapshotValidator::REQUIRED_COUNTERS[$report])),
        );
    }
}

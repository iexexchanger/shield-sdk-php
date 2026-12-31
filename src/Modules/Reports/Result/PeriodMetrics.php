<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports\Result;

use IEXExchanger\Shield\Modules\Checks\RiskBands;
use SensitiveParameter;

/**
 * Group the four summary sections for a single reporting period. A
 * time series can request a subset, so omitted sections remain
 * distinguishable from present sections containing zeroes.
 */
final readonly class PeriodMetrics
{
    /**
     * Retain each available section independently. A complete summary has all four, while a
     * projected time bucket can omit any unrequested section.
     *
     * @param ?array<string, int> $riskBands
     */
    private function __construct(
        /**
         * Measurement completeness and reported window coverage. Null means this bucket
         * excluded the coverage section.
         */
        public ?CoverageMetrics $coverage,

        /**
         * Assessed counts by band code. A null histogram indicates that the projection
         * omitted this section, while an empty period contains measured zeroes.
         */
        public ?array $riskBands,

        /**
         * Acknowledgement counts for enforcement decisions. Null means the caller did not
         * receive this section for the bucket.
         */
        public ?ApplicationMetrics $application,

        /**
         * Known labels and confirmed abuse available for this period. Null represents an
         * omitted section of a projected time series.
         */
        public ?OutcomeMetrics $outcomes,
    ) {
    }

    /**
     * Convert the sections selected by the server. Only published risk band codes enter the
     * histogram, leaving future extension fields in the snapshot document.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            coverage: isset($data['coverage'])
                ? CoverageMetrics::fromValidated($data['coverage'])
                : null,
            riskBands: isset($data['risk_bands'])
                ? array_intersect_key($data['risk_bands'], array_flip(RiskBands::CODES))
                : null,
            application: isset($data['application'])
                ? ApplicationMetrics::fromValidated($data['application'])
                : null,
            outcomes: isset($data['outcomes'])
                ? OutcomeMetrics::fromValidated($data['outcomes'])
                : null,
        );
    }
}

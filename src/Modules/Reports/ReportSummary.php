<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use IEXExchanger\Shield\Modules\Reports\Result\PeriodMetrics;
use SensitiveParameter;

/**
 * Compare the current reporting period with the preceding period in the same snapshot. A
 * coverage query returns the current metrics alone.
 */
final readonly class ReportSummary
{
    /**
     * Keep the counting unit with the observed values. A later assessment of an existing
     * attempt contributes a second record only when follow-up steps are included.
     */
    private function __construct(
        /**
         * Common observation time and data cutoff for both periods. Compare the periods
         * within this snapshot before requesting a newer read.
         */
        public ReportSnapshot $snapshot,

        /**
         * Complete metrics for the requested window. The selected unit and step basis apply
         * consistently to each of its sections.
         */
        public PeriodMetrics $current,

        /**
         * Matching metrics for the preceding period. Null identifies a coverage response
         * that provides no comparison window.
         */
        public ?PeriodMetrics $previous,

        /**
         * Counting unit for the measurements. A null value means the coverage response
         * omitted the unit, so no default is inferred.
         */
        public ?string $unit,

        /**
         * Selection of initial or all assessment steps. Null preserves an omitted step
         * basis on a coverage-only response.
         */
        public ?string $basis,

        /**
         * Identifier of the score scale used by this report. A null value indicates that
         * the coverage response omitted the revision.
         */
        public ?string $scaleVersion,
    ) {
    }

    /**
     * Build both periods from one verified response. Coverage snapshots may omit comparison
     * metadata, so leave it unset when the server did not publish it.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            snapshot: ReportSnapshot::fromValidated($data),
            current: PeriodMetrics::fromValidated($data),
            previous: isset($data['previous']) ? PeriodMetrics::fromValidated($data['previous']) : null,
            unit: $data['unit'] ?? null,
            basis: $data['basis'] ?? null,
            scaleVersion: $data['scale_version'] ?? null,
        );
    }
}

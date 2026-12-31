<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports\Result;

use SensitiveParameter;

/**
 * Describe a single interval advertised by the catalog. The complete set covers all integer
 * scores on the published scale without overlaps or gaps.
 */
final readonly class RiskInterval
{
    /**
     * Keep the identifier and inclusive boundaries together so a chart can order the
     * intervals by their numerical limits even if the server reorders its list.
     */
    private function __construct(
        /**
         * Stable band label used in report histograms. Use it to associate a displayed
         * interval with its count even when labels are reordered.
         */
        public string $code,

        /**
         * Lowest integer score included in this band. The score at this boundary belongs to
         * the interval represented by this object.
         */
        public int $min,

        /**
         * Highest integer score included in this band. When a higher interval exists it
         * begins at the following integer.
         */
        public int $max,
    ) {
    }

    /**
     * Read the published boundaries after the catalog validator has checked both endpoints
     * against the same score scale as live assessments.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            code: $data['code'],
            min: $data['min'],
            max: $data['max'],
        );
    }
}

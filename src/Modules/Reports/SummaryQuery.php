<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

/**
 * A summary period and its aggregation options.
 *
 * The "attempt" unit counts initial checks. The "assessment" unit also counts
 * follow-up decisions after verification or review. Validation occurs when
 * Reports::summary() submits the query.
 */
final readonly class SummaryQuery
{
    /**
     * Use an inclusive start and exclusive end so adjacent queries never
     * count a boundary twice. The chosen unit determines whether several
     * checks within the same attempt contribute one count or several.
     *
     * @param 'attempt'|'assessment' $unit Counting unit.
     * @param array<string, list<string>> $filters Values grouped by dimension.
     * @param list<string> $include Optional report sections.
     * @param 'en'|'ru'|null $language Override the client language for this summary.
     */
    public function __construct(
        /**
         * Inclusive RFC 3339 start of the selected reporting window. An assessment exactly at
         * this instant contributes to the current period.
         */
        public string $from,

        /**
         * Exclusive RFC 3339 end of the window. Reuse this timestamp as the next window's
         * start to keep adjacent totals disjoint.
         */
        public string $to,

        /**
         * Calendar time zone used to resolve period boundaries. A day across a daylight
         * saving transition can cover more or fewer than 24 elapsed hours.
         */
        public string $timezone = 'Etc/UTC',

        /**
         * Choose attempt to count the initial check once or
         * assessment to include later decisions within the same
         * attempt. The request derives its step basis from this
         * selection.
         */
        public string $unit = 'attempt',

        /**
         * Lists of selected values grouped by reporting dimension. An empty map leaves the
         * period unfiltered and is omitted from the wire request.
         */
        public array $filters = [],

        /**
         * Optional section selection for the report. An empty list requests the full set of
         * metrics defined by the service.
         */
        public array $include = [],

        /**
         * Language of the report's human-readable explanations. A null value inherits the
         * reporting connection's preference for this request.
         */
        public ?string $language = null,
    ) {
    }

    /**
     * Convert the window to Shield request fields. Unset language inherits
     * the connection preference. Omit empty filters to avoid encoding a
     * list where the protocol expects a map of dimensions.
     *
     * @return array<string, mixed> Parameters accepted by Reports::summary().
     */
    public function fields(): array
    {
        return array_filter([
            'from' => $this->from,
            'to' => $this->to,
            'timezone' => $this->timezone,
            'unit' => $this->unit,
            'basis' => $this->unit === 'assessment' ? 'all' : 'initial',
            'filters' => $this->filters,
            'include' => $this->include,
            'language' => $this->language,
        ], static fn (mixed $value): bool => $value !== null && $value !== []);
    }
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use DateTimeImmutable;
use IEXExchanger\Shield\Modules\Reports\Result\PolicyCriterion;
use IEXExchanger\Shield\Modules\Reports\Result\RiskInterval;
use SensitiveParameter;

/**
 * Describe the reports and policy settings visible to this
 * connection. A reporting grant can expose only a subset of
 * project operations, and an unpublished policy can have no
 * criteria.
 */
final readonly class ReportCatalog
{
    /**
     * Retain the granted methods and query limits alongside the score
     * scale. Callers can build valid selections without assuming that
     * another project has the same reporting capabilities.
     *
     * @param list<string> $methods
     * @param list<string> $dimensions
     * @param list<string> $sections
     * @param list<string> $assessmentStatuses
     * @param list<string> $units
     * @param list<string> $bases
     * @param array<string, int> $maxDays
     * @param array<string, int> $limits
     * @param list<PolicyCriterion> $criteria
     * @param list<RiskInterval> $riskBands
     */
    private function __construct(
        /**
         * Publication metadata for this catalog read. Use the observation time to
         * distinguish successive policy revisions returned by the same grant.
         */
        public ReportSnapshot $snapshot,

        /**
         * Report and export operations available to the current connection. Check
         * membership before offering a corresponding action in an operator interface.
         */
        public array $methods,

        /**
         * Dimension names advertised for filtering and grouping. Individual reports still
         * restrict which dimensions can be selected together.
         */
        public array $dimensions,

        /**
         * Available summary projections. A time series can request selected sections to
         * limit the measurements returned for each bucket.
         */
        public array $sections,

        /**
         * Supported states of measurement completeness. A partial score remains distinct
         * from an attempt for which no score was available.
         */
        public array $assessmentStatuses,

        /**
         * Counting units accepted by the reporting service. Attempt counts start at the
         * initial step, while assessment counts include follow-ups.
         */
        public array $units,

        /**
         * Available step selections for the corresponding counting units. Initial and all
         * describe which assessments can contribute to a total.
         */
        public array $bases,

        /**
         * Largest permitted number of records in a single page. A final page or an empty
         * result can contain fewer records.
         */
        public int $maxPageSize,

        /**
         * Maximum number of dimensions in a breakdown. Dimension order is significant when
         * displaying a group within a parent group.
         */
        public int $maxGroupBy,

        /**
         * Snapshot lifetime in seconds. Schedule page retrieval within that interval when a
         * reader needs a consistent view of the result.
         */
        public int $snapshotSeconds,

        /**
         * Maximum query span in calendar days keyed by bucket resolution. Minute and hourly
         * reports can have shorter limits than daily reports.
         */
        public array $maxDays,

        /**
         * Named request and export limits advertised by the server. Each counter applies to
         * the scope and period named in its key.
         */
        public array $limits,

        /**
         * Revision visible to the current reporting connection. A null revision indicates
         * that the project has no published policy.
         */
        public ?int $policyVersion,

        /**
         * Instant at which the published revision became effective. Null means the catalog
         * supplied no activation time.
         */
        public ?DateTimeImmutable $effectiveFrom,

        /**
         * Risk score at which the policy requests manual review. An unpublished policy can
         * omit this threshold, represented by null.
         */
        public ?int $reviewAt,

        /**
         * Revision of the score-to-band mapping used by this project. Match it to a report
         * before labeling its historical histogram.
         */
        public string $scaleVersion,

        /**
         * Rules associated with this catalog revision. The list can be empty when there is
         * no active policy for the project.
         */
        public array $criteria,

        /**
         * Complete set of verified intervals. Match intervals by code rather than relying
         * on the position at which the server returned them.
         */
        public array $riskBands,
    ) {
    }

    /**
     * Convert the validated policy criteria and risk intervals in
     * their published order. Preserve an unpublished policy as a
     * nullable revision and keep its optional dates separate.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            snapshot: ReportSnapshot::fromValidated($data),
            methods: $data['methods'],
            dimensions: $data['dimensions'],
            sections: $data['sections'],
            assessmentStatuses: $data['assessment_statuses'],
            units: $data['unit'],
            bases: $data['basis'],
            maxPageSize: $data['max_page_size'],
            maxGroupBy: $data['max_group_by'],
            snapshotSeconds: $data['snapshot_seconds'],
            maxDays: $data['max_days'],
            limits: $data['limits'],
            policyVersion: $data['policy_version'] ?? null,
            effectiveFrom: isset($data['effective_from']) ? new DateTimeImmutable($data['effective_from']) : null,
            reviewAt: $data['review_at'] ?? null,
            scaleVersion: $data['scale_version'],
            criteria: array_map(PolicyCriterion::fromValidated(...), array_values($data['criteria'])),
            riskBands: array_map(RiskInterval::fromValidated(...), array_values($data['risk_bands'])),
        );
    }
}

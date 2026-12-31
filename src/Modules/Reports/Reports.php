<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use Generator;
use IEXExchanger\Shield\Core\Protocol\Dispatcher;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Modules\Reports\Result\Attempt;
use IEXExchanger\Shield\Modules\Reports\Result\BreakdownGroup;
use IEXExchanger\Shield\Modules\Reports\Result\Campaign;
use IEXExchanger\Shield\Modules\Reports\Result\TimeBucket;
use IEXExchanger\Shield\ShieldException;

/**
 * Read project analytics through a server-side reporting key.
 *
 * Period queries use inclusive "from" and exclusive "to" RFC 3339 timestamps.
 * Single-page methods preserve the response metadata and any new measurements.
 * Save the idempotency key with the original query when replaying a read.
 */
final readonly class Reports
{
    use UsageForecast;

    /**
     * Reuse the report executor bound to this connection. All requests share
     * its response checks and default language without sharing cursor state.
     *
     * @internal Obtain this module from Shield.
     */
    public function __construct(
        /**
         * Reporting connection that owns query validation and receipt checks.
         * Cursor progress is local to each iterator using this dispatcher.
         */
        private Dispatcher $dispatcher,
    ) {
    }

    /**
     * Discover available reports, criteria and risk bands for this grant.
     * Build navigation from the returned methods. A grant for a different
     * project can expose a different set of reports.
     *
     * @throws ShieldException If the catalogue cannot be retrieved or validated.
     */
    public function catalog(?string $key = null): ReportCatalog
    {
        $data = $this->dispatcher->send(Operation::ReportsCatalog, [], $key);

        return ReportCatalog::fromValidated($data);
    }

    /**
     * Compare the requested period with its preceding period. Pass a
     * SummaryQuery for a typed window or a prepared query when replaying
     * a job. Both paths use the same validation and counting unit.
     *
     * @param SummaryQuery|array<string, mixed> $query Typed summary or explicit query fields.
     *
     * @throws ShieldException If the query or either summary is invalid, or the request fails.
     */
    public function summary(#[\SensitiveParameter] SummaryQuery|array $query, ?string $key = null): ReportSummary
    {
        $fields = $query instanceof SummaryQuery ? $query->fields() : $query;

        $data = $this->dispatcher->send(Operation::ReportsSummary, $fields, $key);

        return ReportSummary::fromValidated($data);
    }

    /**
     * Read consecutive time buckets at minute, hour or day resolution.
     * Keep the requested time zone when rendering boundaries and distinguish
     * the final partial interval from a completed one.
     *
     * @param array<string, mixed> $query Period, filters and optional report settings.
     *
     * @return ReportPage<TimeBucket>
     *
     * @throws ShieldException If the request is invalid, transport fails or the snapshot is inconsistent.
     */
    public function timeseries(#[\SensitiveParameter] array $query, ?string $key = null): ReportPage
    {
        $data = $this->dispatcher->send(Operation::ReportsTimeseries, $query, $key);

        return ReportPage::fromValidated($data, TimeBucket::fromValidated(...));
    }

    /**
     * Group measurements by the selected dimensions in group_by.
     * Preserve their order when labeling a chart. The same label can occur
     * under multiple parent groups in a two-dimensional breakdown.
     *
     * @param array<string, mixed> $query Period, filters and optional report settings.
     *
     * @return ReportPage<BreakdownGroup>
     *
     * @throws ShieldException If the request is invalid, transport fails or the snapshot is inconsistent.
     */
    public function breakdown(#[\SensitiveParameter] array $query, ?string $key = null): ReportPage
    {
        $data = $this->dispatcher->send(Operation::ReportsBreakdown, $query, $key);

        return ReportPage::fromValidated($data, BreakdownGroup::fromValidated(...));
    }

    /**
     * List attempts in the selected window. One attempt can contain
     * several assessments. Use assessment() with a returned identifier
     * to inspect a specific decision and its supporting evidence.
     *
     * @param array<string, mixed> $query Period, filters and optional report settings.
     *
     * @return ReportPage<Attempt>
     *
     * @throws ShieldException If the request is invalid, transport fails or the snapshot is inconsistent.
     */
    public function attempts(#[\SensitiveParameter] array $query, ?string $key = null): ReportPage
    {
        $data = $this->dispatcher->send(Operation::ReportsAttempts, $query, $key);

        return ReportPage::fromValidated($data, Attempt::fromValidated(...));
    }

    /**
     * Retrieve one assessment and the event timeline of its attempt.
     * The decision belongs to the requested assessment. A timeline entry
     * can describe another step or an operator label with a null ID.
     * Match assessmentId before attributing an event to this decision.
     *
     * @throws ShieldException If the identifier or response is invalid, or the request fails.
     */
    public function assessment(string $assessmentId, ?string $key = null): AssessmentDetail
    {
        $data = $this->dispatcher->send(Operation::ReportsAssessment, ['assessment_id' => $assessmentId], $key);

        return AssessmentDetail::fromValidated($data);
    }

    /**
     * List campaigns associated with attempts in this period. Preserve
     * the returned campaign identifiers if the operator will open details
     * later. Display names can recur across separate campaigns.
     *
     * @param array<string, mixed> $query Period, filters and optional report settings.
     *
     * @return ReportPage<Campaign>
     *
     * @throws ShieldException If the request is invalid, transport fails or the snapshot is inconsistent.
     */
    public function campaigns(#[\SensitiveParameter] array $query, ?string $key = null): ReportPage
    {
        $data = $this->dispatcher->send(Operation::ReportsCampaigns, $query, $key);

        return ReportPage::fromValidated($data, Campaign::fromValidated(...));
    }

    /**
     * Inspect the attempts and daily counts for one campaign. Use the ID
     * from campaigns() on this same connection. A missing campaign raises
     * an error and must not be displayed as zero activity.
     *
     * @throws ShieldException If the identifier or response is invalid, or the request fails.
     */
    public function campaign(string $campaignId, ?string $key = null): CampaignDetail
    {
        $data = $this->dispatcher->send(Operation::ReportsCampaign, ['campaign_id' => $campaignId], $key);

        return CampaignDetail::fromValidated($data);
    }

    /**
     * Compare registration checks with reported account creations.
     * A decision to allow a signup does not show that the application
     * committed the account. Use the linked outcomes for that count.
     *
     * @param array<string, mixed> $query Period, filters and optional report settings.
     *
     * @throws ShieldException If the request is invalid, transport fails or the snapshot is inconsistent.
     */
    public function registrations(#[\SensitiveParameter] array $query, ?string $key = null): CounterReport
    {
        $data = $this->dispatcher->send(Operation::ReportsRegistrations, $query, $key);

        return CounterReport::fromValidated($data, 'registrations');
    }

    /**
     * Inspect delivery outcomes supplied by the site for email attempts.
     * An accepted send and a verified mailbox are separate transitions.
     * Read the corresponding counters before computing a conversion rate.
     *
     * @param array<string, mixed> $query Period, filters and optional report settings.
     *
     * @throws ShieldException If the request is invalid, transport fails or the snapshot is inconsistent.
     */
    public function mail(#[\SensitiveParameter] array $query, ?string $key = null): CounterReport
    {
        $data = $this->dispatcher->send(Operation::ReportsMail, $query, $key);

        return CounterReport::fromValidated($data, 'mail');
    }

    /**
     * Read network observations and conflicts between data sources.
     * Keep unavailable measurements separate from negative observations
     * when comparing traffic across networks or time periods.
     *
     * @param array<string, mixed> $query Period, filters and optional report settings.
     *
     * @throws ShieldException If the request is invalid, transport fails or the snapshot is inconsistent.
     */
    public function network(#[\SensitiveParameter] array $query, ?string $key = null): CounterReport
    {
        $data = $this->dispatcher->send(Operation::ReportsNetwork, $query, $key);

        return CounterReport::fromValidated($data, 'network');
    }

    /**
     * Follow reported orders through reserve and payment transitions.
     * A positive assessment only authorized an attempt. Count a payment
     * from the reported business outcome, even if it arrived later.
     *
     * @param array<string, mixed> $query Period, filters and optional report settings.
     *
     * @throws ShieldException If the request is invalid, transport fails or the snapshot is inconsistent.
     */
    public function exchange(#[\SensitiveParameter] array $query, ?string $key = null): CounterReport
    {
        $data = $this->dispatcher->send(Operation::ReportsExchange, $query, $key);

        return CounterReport::fromValidated($data, 'exchange');
    }

    /**
     * Measure which checks have usable evidence in the selected period.
     * If a ratio is unavailable, preserve the reason supplied by Shield.
     * Displaying zero would incorrectly imply a measured failure.
     *
     * @param array<string, mixed> $query Period, filters and optional report settings.
     *
     * @throws ShieldException If the request is invalid, transport fails or the snapshot is inconsistent.
     */
    public function coverage(#[\SensitiveParameter] array $query, ?string $key = null): ReportSummary
    {
        $data = $this->dispatcher->send(Operation::ReportsCoverage, $query, $key);

        return ReportSummary::fromValidated($data);
    }

    /**
     * Compare decisions with the outcomes known at the snapshot cutoff.
     * Keep pending or missing labels separate from confirmed classifications
     * when computing the share of incorrect decisions.
     *
     * @param array<string, mixed> $query Period, filters and optional report settings.
     *
     * @throws ShieldException If the request is invalid, transport fails or the snapshot is inconsistent.
     */
    public function effectiveness(#[\SensitiveParameter] array $query, ?string $key = null): CounterReport
    {
        $data = $this->dispatcher->send(Operation::ReportsEffectiveness, $query, $key);

        return CounterReport::fromValidated($data, 'effectiveness');
    }

    /**
     * Reconcile charged units against the application's receipt ledger.
     * Use the same project and reporting window on both sides. Delivery
     * retries alone do not establish that another unit was charged.
     *
     * @param array<string, mixed> $query Period and report options. Event filters are not allowed.
     *
     * @throws ShieldException If the query or response is invalid, or the request fails.
     */
    public function usage(#[\SensitiveParameter] array $query, ?string $key = null): UsageReport
    {
        $data = $this->dispatcher->send(Operation::ReportsUsage, $query, $key);

        return UsageReport::fromValidated($data);
    }

    /**
     * Read one page of changes after a previously committed cursor.
     *
     * Store nextCursor only after processing every item. An empty final page may
     * return the previous cursor. Keep this position separate from snapshot cursors.
     *
     * @param int<1, 200> $pageSize Maximum number of changes to return.
     *
     * @throws ShieldException If the read fails or the change sequence is inconsistent.
     */
    public function changes(
        #[\SensitiveParameter]
        ?string $cursor = null,
        int $pageSize = QueryValidator::DEFAULT_PAGE_SIZE,
        ?string $key = null,
    ): ChangePage {
        $query = ['page_size' => $pageSize];

        if ($cursor !== null) {
            $query['cursor'] = $cursor;
        }

        $data = $this->dispatcher->send(Operation::ReportsChanges, $query, $key);

        return ChangePage::fromValidated($data);
    }

    /**
     * Iterate lazily through one paginated report. The iterator verifies
     * snapshot continuity and cursor progress before exposing each page.
     * Commit the current page before requesting another to bound memory
     * and keep recovery independent of later transport failures.
     *
     * @param 'attempts'|'campaigns'|'timeseries'|'breakdown' $report Snapshot to traverse.
     * @param array<string, mixed> $query Initial query, optionally including a resume cursor.
     *
     * @return Generator<int, ReportPage<Attempt>|ReportPage<Campaign>|ReportPage<TimeBucket>|ReportPage<BreakdownGroup>>
     *
     * @throws ShieldException During iteration if a request fails, the cursor repeats or the snapshot changes.
     */
    public function pages(string $report, #[\SensitiveParameter] array $query): Generator
    {
        $read = match ($report) {
            'timeseries' => $this->timeseries(...),
            'breakdown' => $this->breakdown(...),
            'attempts' => $this->attempts(...),
            'campaigns' => $this->campaigns(...),
            default => throw new ShieldException('invalid_payload', language: $this->dispatcher->language()),
        };

        $snapshotId = null;
        $asOf = null;
        $dataUntil = null;
        $seen = [];
        do {
            $page = $read($query);
            $snapshotId ??= $page->snapshot->snapshotId;
            $asOf ??= $page->snapshot->asOf;
            $dataUntil ??= $page->snapshot->dataUntil;

            if (isset($query['cursor'])) {
                $seen[$query['cursor']] = true;
            }

            $next = $page->nextCursor;

            if (
                $snapshotId !== $page->snapshot->snapshotId
                || $asOf != $page->snapshot->asOf
                || $dataUntil != $page->snapshot->dataUntil
                || ($next !== null && isset($seen[$next]))
            ) {
                throw new ShieldException('invalid_response', language: $this->dispatcher->language());
            }
            yield $page;

            /*
             * A worker may hold the durable cursor by reference. Advancing
             * an iterator must never commit a checkpoint on its behalf.
             */
            $query = ['cursor' => $next] + $query;
        } while ($next !== null);
    }
}

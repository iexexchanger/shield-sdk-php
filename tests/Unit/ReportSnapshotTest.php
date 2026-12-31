<?php

declare(strict_types=1);

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use IEXExchanger\Shield\Modules\Checks\Decision;
use IEXExchanger\Shield\Modules\Reports\Result\Attempt;
use IEXExchanger\Shield\Modules\Reports\Result\TimeBucket;
use IEXExchanger\Shield\Modules\Reports\SnapshotValidator;
use IEXExchanger\Shield\Shield;
use IEXExchanger\Shield\ShieldException;
use PHPUnit\Framework\TestCase;

/**
 * Verify the report contract before a page reaches an application. The
 * examples include a genuine unassessed result and a measured counterpart
 * so that a missing score cannot silently turn into a zero.
 */
final class ReportSnapshotTest extends TestCase
{
    /**
     * Match the language of the shared reporting fixtures. Query validation
     * must compare it with the language echoed by each report.
     */
    private const array QUERY = ['language' => 'ru'];

    /**
     * Snapshot fields shared by every synthetic report. Only the body of each
     * report changes, leaving the cutoff and observation time stable.
     *
     * @var array<string, mixed>
     */
    private array $metadata;

    /**
     * Complete measured assessment built from the shared contract example.
     * Tests override individual fields to exercise missing or inconsistent data.
     *
     * @var array<string, mixed>
     */
    private array $attempt;

    /**
     * Reuse the integration fixtures for the envelope and assessment fields.
     * Every case then changes a single part of the contract under test.
     */
    protected function setUp(): void
    {
        $example = json_decode(
            file_get_contents(__DIR__.'/../fixtures/sdk/report-details-contract.json'),
            true,
            flags: JSON_THROW_ON_ERROR,
        );
        $this->metadata = $example['metadata'];
        $this->attempt = $example['measured'] + $example['assessment'];
    }

    /**
     * Deliver the selected fixtures through the normal HTTP and receipt pipeline.
     * Reusing one connection verifies that the requested operation selects the
     * correct model independently for every response.
     *
     * @param array<string, mixed> ...$documents
     */
    private function connection(array ...$documents): Shield
    {
        $responses = new MockHandler();

        foreach ($documents as $document) {
            $responses->append(new Response(
                200,
                ['X-Shield-Contract' => '2.0', 'Content-Type' => 'application/json'],
                json_encode($document, JSON_THROW_ON_ERROR),
            ));
        }

        return Shield::connect(
            apiKey: str_repeat('t', 48),
            baseUrl: 'https://api.example/s/'.str_repeat('b', 64),
            language: $this->metadata['language'],
            http: new GuzzleClient(['handler' => HandlerStack::create($responses)]),
        );
    }

    /**
     * Check each related decision against its own evidence. A later attempt
     * cannot supply a prior step, even when both refer to the same action.
     */
    public function testRelatedStepsShareTheAttemptButHaveDistinctAssessments(): void
    {
        $query = self::QUERY + ['assessment_id' => $this->attempt['assessment_id']];
        $detail = $this->metadata + $this->attempt;
        $previous = ['assessment_id' => 'previous_step', 'decision' => 'review'] + $this->attempt;
        unset($previous['timeline'], $previous['related_steps']);
        $detail['related_steps'] = [$previous];
        self::assertTrue(SnapshotValidator::valid('assessment', $query, $detail));

        foreach ([
            [$previous, $previous],
            [$this->attempt],
            [['attempt_id' => 'other_attempt'] + $previous],
            [['action' => 'exchange.create'] + $previous],
            [['risk_score' => 0] + $previous],
            [['data_quality' => null] + $previous],
        ] as $steps) {
            $detail['related_steps'] = $steps;
            self::assertFalse(SnapshotValidator::valid('assessment', $query, $detail));
        }
    }

    /**
     * Campaign days use the reporting calendar. A leap day can be valid,
     * while a plausible-looking impossible date or a missing day changes
     * the interpretation of the total.
     */
    public function testCampaignCalendarAccountsForEveryAttempt(): void
    {
        $query = self::QUERY + ['campaign_id' => 'wave_1'];
        $campaign = $this->metadata + [
            'campaign_id' => 'wave_1',
            'attempts' => 3,
            'from' => '2024-02-28T12:00:00Z',
            'to' => '2024-02-29T12:00:00Z',
            'daily' => ['2024-02-28' => 1, '2024-02-29' => 2],
        ];

        $result = $this->connection($campaign)->reports->campaign('wave_1');
        self::assertSame($campaign['daily'], $result->daily);

        foreach ([
            ['daily' => ['2026-02-29' => 3]],
            ['daily' => ['2024-2-29' => 3]],
            ['daily' => ['2024-02-28' => 1, '2024-02-29' => 1]],
            ['daily' => ['2024-02-28' => 2, '2024-02-29' => 2]],
            ['to' => '2024-02-28T11:59:59Z'],
        ] as $changes) {
            self::assertFalse(SnapshotValidator::valid('campaign', $query, $changes + $campaign));
        }
    }

    /**
     * A cancelled job has no file. Reject a stale poll or leftover file
     * fields even when the job identifier matches the cancellation request.
     */
    public function testCancellationRequiresAnExplicitTerminalReceipt(): void
    {
        $query = self::QUERY + ['export_id' => str_repeat('e', 64)];
        $receipt = $this->metadata + $query + [
            'expires_at' => '2027-01-01T00:00:00Z',
            'format' => 'jsonl',
            'status' => 'cancelled',
        ];
        self::assertTrue(SnapshotValidator::valid('exports/cancel', $query, $receipt));

        foreach ([['status' => 'queued'], ['status' => 'failed'], ['bytes' => 0], ['rows' => null]] as $patch) {
            self::assertFalse(SnapshotValidator::valid('exports/cancel', $query, $patch + $receipt));
        }
    }

    /**
     * A page continuation keeps both cutoffs fixed. A reused snapshot ID
     * alone cannot establish that successive pages share the same history.
     */
    public function testIterationStopsBeforeExposingAChangedCutoff(): void
    {
        $page = $this->metadata + ['items' => [$this->attempt]];
        $first = $page + ['next_cursor' => $page['snapshot_id'].str_repeat('c', 64)];
        $window = ['from' => '2026-12-10T09:00:00Z', 'to' => '2026-12-10T10:00:00Z'];

        foreach (['as_of', 'data_until'] as $field) {
            $second = [$field => '2026-12-10T09:59:00Z'] + $page;
            $pages = $this->connection($first, $second)->reports->pages('attempts', $window);
            self::assertSame($first['next_cursor'], $pages->current()->nextCursor);

            try {
                $pages->next();
                self::fail('Unexpected second page with changed '.$field);
            } catch (ShieldException $error) {
                self::assertSame('invalid_response', $error->getMessage());
            }
        }
    }

    /**
     * A server may omit optional coverage metadata. Published values must
     * match the query, and observations never count as pending enforcement.
     */
    public function testCoveragePreservesScopeAndShadowCounts(): void
    {
        $fixture = json_decode(
            file_get_contents(__DIR__.'/../fixtures/api/examples/reports.json'),
            true,
            flags: JSON_THROW_ON_ERROR,
        );
        $summary = $fixture['response'];
        $summary['application']['observed'] = 18;
        $report = $this->connection($summary)->reports->coverage($fixture['request']);
        self::assertSame(18, $report->current->application->observed);
        self::assertNull($report->previous->application->observed);

        foreach ([
            ['basis' => 'all'],
            ['scale_version' => 'other'],
            ['unit' => 'assessment'],
            ['application' => ['observed' => -1] + $summary['application']],
        ] as $patch) {
            self::assertFalse(SnapshotValidator::valid('coverage', self::QUERY, $patch + $summary));
        }

        unset($summary['unit'], $summary['basis'], $summary['scale_version'], $summary['previous']);
        self::assertTrue(SnapshotValidator::valid('coverage', self::QUERY, $summary));
        self::assertFalse(SnapshotValidator::valid('summary', self::QUERY, $summary));
    }

    /**
     * Verify the distinction between a historical assessment, an attempt brief
     * and an operator annotation. The latter carries no applied action and has
     * no assessment ID even though it shares the attempt's timeline.
     */
    public function testHistoricalAssessmentKeepsTimelineAttributionAndNullableRisk(): void
    {
        $detail = $this->metadata + $this->attempt;
        $unknown = [
            'assessment_status' => 'not_assessed',
            'risk' => null,
            'risk_score' => null,
            'risk_band' => null,
        ] + $detail;

        $shield = $this->connection(
            $this->metadata + ['items' => [$this->attempt]],
            $detail,
            $unknown,
        );
        $page = $shield->reports->attempts([
            'from' => '2026-12-10T09:00:00Z',
            'to' => '2026-12-10T10:00:00Z',
        ]);
        self::assertInstanceOf(Attempt::class, $page->items[0]);
        self::assertNull($page->nextCursor);
        $record = $shield->reports->assessment($page->items[0]->assessmentId);
        self::assertSame(Decision::Allow, $record->decision);
        self::assertSame(45, $record->risk->email);
        self::assertSame(67, $record->riskScore);
        self::assertSame(1, $record->dataQuality->applicable);
        self::assertSame(['email'], $record->dataQuality->missing);
        self::assertSame($record->assessmentId, $record->timeline[0]->assessmentId);
        self::assertSame(Decision::Allow, $record->timeline[0]->appliedDecision);
        self::assertGreaterThan($record->timeline[0]->at, $record->timeline[0]->recordedAt);
        self::assertNull($record->timeline[1]->assessmentId);
        self::assertNull($record->timeline[1]->appliedDecision);
        self::assertSame($detail, $record->snapshot->document());
        self::assertStringNotContainsString($detail['message'], print_r($record->snapshot, true));

        $unmeasured = $shield->reports->assessment($record->assessmentId);
        self::assertNull($unmeasured->risk);
        self::assertNull($unmeasured->riskScore);
        self::assertNull($unmeasured->riskBand);
    }

    /**
     * Preserve the largest supported object version as a decimal string. A
     * resumed feed with no further publications can return the same checkpoint.
     */
    public function testChangePagesKeepDecimalVersionsAndIdleCheckpoints(): void
    {
        $cursor = 'a5818b5c-ac6e-4dbf-8d80-22fb79b96dcf';
        $change = [
            'operation' => 'feedback',
            'cursor' => $cursor,
            'object_version' => '9223372036854775807',
            'assessment_id' => $this->attempt['assessment_id'],
            'recorded_at' => '2026-12-10T09:51:00Z',
        ];
        $checkpoint = $this->metadata + ['has_more' => false, 'next_cursor' => $cursor];
        $shield = $this->connection(
            $checkpoint + ['items' => [$change]],
            $checkpoint + ['items' => []],
        );
        $page = $shield->reports->changes();
        self::assertSame($change['object_version'], $page->items[0]->objectVersion);
        self::assertSame($page->items[0]->cursor, $page->nextCursor);
        self::assertFalse($page->hasMore);
        $idle = $shield->reports->changes($page->nextCursor);
        self::assertSame([], $idle->items);
        self::assertSame($cursor, $idle->nextCursor);
    }

    /**
     * Keep job metadata separate from download bytes. Polling returns a new
     * immutable observation and does not change the state of an earlier receipt.
     */
    public function testOnlyReadyJobsExposeAFileManifest(): void
    {
        $id = str_repeat('f', 64);
        $base = $this->metadata + [
            'export_id' => $id,
            'expires_at' => '2027-01-01T00:00:00Z',
            'format' => 'csv',
        ];
        $shield = $this->connection(
            $base + ['status' => 'queued'],
            $base + [
                'status' => 'ready',
                'bytes' => 0,
                'rows' => 0,
                'sha256' => hash('sha256', ''),
                'encoding' => 'identity',
            ],
            $base + ['status' => 'cancelled'],
        );
        $job = $shield->exports->create('summary', [
            'from' => '2026-12-10T09:00:00Z',
            'to' => '2026-12-10T10:00:00Z',
        ], 'csv', 'create_report');
        $ready = $shield->exports->status($job->exportId);
        self::assertSame('queued', $job->status);
        self::assertNull($job->manifest);
        self::assertSame('ready', $ready->status);
        self::assertSame(0, $ready->manifest->bytes);
        self::assertSame(0, $ready->manifest->rows);
        self::assertSame(hash('sha256', ''), $ready->manifest->sha256);
        self::assertSame('identity', $ready->manifest->encoding);
        $cancelled = $shield->exports->cancel($ready->exportId, 'cancel_report');
        self::assertSame('cancelled', $cancelled->status);
        self::assertNull($cancelled->manifest);
    }

    /**
     * Band order and extra fields may vary. Every code must still describe
     * exactly the scores used by the live assessment service.
     */
    public function testCatalogReconcilesThePublishedScale(): void
    {
        $catalog = $this->metadata + [
            'methods' => ['summary'],
            'dimensions' => ['action'],
            'sections' => ['coverage'],
            'max_page_size' => 200,
            'max_group_by' => 2,
            'snapshot_seconds' => 900,
            'max_days' => ['day' => 90],
            'limits' => ['key_per_minute' => 120],
            'assessment_statuses' => ['complete', 'partial', 'not_assessed'],
            'unit' => ['attempt', 'assessment'],
            'basis' => ['initial', 'all'],
            'policy_version' => null,
            'scale_version' => 'bands-1',
            'criteria' => [],
            'risk_bands' => [
                ['code' => 'R0', 'min' => 0, 'max' => 9],
                ['code' => 'R1', 'min' => 10, 'max' => 29],
                ['code' => 'R2', 'min' => 30, 'max' => 44],
                ['code' => 'R3', 'min' => 45, 'max' => 59],
                ['code' => 'R4', 'min' => 60, 'max' => 69],
                ['code' => 'R5', 'min' => 70, 'max' => 84],
                ['code' => 'R6', 'min' => 85, 'max' => 100],
            ],
        ];
        self::assertTrue(SnapshotValidator::valid('catalog', self::QUERY, $catalog));

        $published = [
            'policy_version' => 2,
            'effective_from' => '2026-12-01T12:00:00Z',
            'review_at' => 40,
            'criteria' => [[
                'action' => 'auth.register',
                'signal' => 'DISPOSABLE_EMAIL',
                'category' => 'mail.disposable',
                'unit' => 'flag',
                'effect' => 'review',
                'requires' => ['email.domain'],
                'threshold' => 1,
                'points' => 50,
                'enabled' => true,
                'excepted' => false,
            ]],
        ] + $catalog;
        self::assertTrue(SnapshotValidator::valid('catalog', self::QUERY, $published));
        $shield = $this->connection($catalog, $published);
        $initial = $shield->reports->catalog();
        self::assertNull($initial->policyVersion);
        self::assertNull($initial->effectiveFrom);
        self::assertSame('R6', $initial->riskBands[6]->code);
        $active = $shield->reports->catalog();
        self::assertSame(2, $active->policyVersion);
        self::assertSame(40, $active->reviewAt);
        self::assertSame('2026-12-01', $active->effectiveFrom->format('Y-m-d'));
        self::assertSame(50, $active->criteria[0]->points);
        self::assertSame(['email.domain'], $active->criteria[0]->requires);
        unset($published['review_at']);
        self::assertFalse(SnapshotValidator::valid('catalog', self::QUERY, $published));

        $bands = array_reverse($catalog['risk_bands']);
        $catalog['risk_bands'] = $bands;
        self::assertTrue(SnapshotValidator::valid('catalog', self::QUERY, $catalog));

        foreach ([
            ['scale_version' => 'unknown'],
            ['criteria' => ['invalid']],
            ['methods' => ['summary', 'summary']],
            ['max_page_size' => 201],
            ['risk_bands' => array_column($bands, 'code')],
            ['risk_bands' => array_column($bands, null, 'code')],
            ['risk_bands' => array_slice($bands, 1)],
            ['risk_bands' => [$bands[1]] + $bands],
            ['risk_bands' => [['min' => 86] + $bands[0]] + $bands],
            ['risk_bands' => [['max' => 101] + $bands[0]] + $bands],
        ] as $invalid) {
            self::assertFalse(SnapshotValidator::valid('catalog', self::QUERY, $invalid + $catalog));
        }
    }

    /**
     * A page can contain both known and unknown measurements. A malformed
     * second row invalidates the whole page before the iterator yields it.
     */
    public function testPagesRequireRowsForTheRequestedReport(): void
    {
        $campaign = ['campaign_id' => 'wave_1', 'attempts' => 4];
        $group = ['kind' => 'unknown', 'count' => 3];

        foreach ([
            ['attempts', $this->attempt, ['attempt_id' => 'missing_fields']],
            ['attempts', $this->attempt, ['risk_band' => 'R0'] + $this->attempt],
            ['attempts', $this->attempt, ['assessment_status' => 'not_assessed'] + $this->attempt],
            ['campaigns', $campaign, ['attempts' => '4'] + $campaign],
            ['campaigns', $campaign, ['campaign_id' => ''] + $campaign],
            ['breakdown', $group, ['count' => -1] + $group],
            ['breakdown', $group, ['kind' => 'invalid'] + $group],
        ] as [$method, $valid, $invalid]) {
            $page = $this->metadata + ['items' => [$valid]];
            self::assertTrue(SnapshotValidator::valid($method, self::QUERY, $page));
            $page['items'][] = $invalid;
            self::assertFalse(SnapshotValidator::valid($method, self::QUERY, $page));
        }
    }

    /**
     * An include projection intentionally omits other sections. Retain
     * validation within each section and reconcile totals when both the
     * coverage and risk distribution are present.
     */
    public function testTimeBucketsRespectProjectionsAndPartialPeriods(): void
    {
        $summary = json_decode(
            file_get_contents(__DIR__.'/../fixtures/api/examples/reports.json'),
            true,
            flags: JSON_THROW_ON_ERROR,
        )['response'];
        $interval = [
            'from' => '2026-12-10T09:00:00Z',
            'to' => '2026-12-10T11:00:00Z',
            'partial' => true,
        ];
        $page = $this->metadata + ['items' => [$interval + $summary]];
        self::assertTrue(SnapshotValidator::valid('timeseries', self::QUERY, $page));

        foreach (['coverage', 'risk_bands', 'application', 'outcomes'] as $section) {
            $query = self::QUERY + ['include' => [$section]];
            $page['items'] = [$interval + [$section => $summary[$section]]];
            self::assertTrue(SnapshotValidator::valid('timeseries', $query, $page));
            self::assertFalse(SnapshotValidator::valid('timeseries', self::QUERY, $page));
            $page['items'][0][$section] = null;
            self::assertFalse(SnapshotValidator::valid('timeseries', $query, $page));
        }

        $query = self::QUERY + ['include' => ['risk_bands']];
        $histogram = array_fill_keys(array_keys($summary['risk_bands']), 0);
        $histogram['R0'] = 9_007_199_254_740_991;
        $page['items'] = [$interval + ['risk_bands' => $histogram]];
        self::assertTrue(SnapshotValidator::valid('timeseries', $query, $page));
        $page['items'][0]['risk_bands']['R1'] = 1;
        self::assertFalse(SnapshotValidator::valid('timeseries', $query, $page));

        $query = self::QUERY + ['include' => ['risk_bands', 'coverage']];
        $projected = $interval + array_intersect_key($summary, array_flip($query['include']));
        $page['items'] = [$projected];
        $shield = $this->connection($page);
        $series = $shield->reports->timeseries([
            'from' => $interval['from'],
            'to' => $interval['to'],
            'interval' => 'hour',
            'include' => $query['include'],
        ]);
        $bucket = $series->items[0];
        self::assertInstanceOf(TimeBucket::class, $bucket);
        self::assertTrue($bucket->partial);
        self::assertSame(960, $bucket->metrics->coverage->assessed);
        self::assertSame(530, $bucket->metrics->riskBands['R0']);
        self::assertNull($bucket->metrics->application);
        self::assertNull($bucket->metrics->outcomes);
        self::assertTrue(SnapshotValidator::valid('timeseries', $query, $page));
        $page['items'][0]['risk_bands']['R0']++;
        self::assertFalse(SnapshotValidator::valid('timeseries', $query, $page));

        foreach ([['from' => $interval['to']], ['partial' => 1], ['to' => 'invalid']] as $invalid) {
            $page['items'] = [$invalid + $projected];
            self::assertFalse(SnapshotValidator::valid('timeseries', $query, $page));
        }
    }

    /**
     * Missing counters cannot stand for measured zeros. The usage report
     * may have no retry telemetry, but must indicate that explicitly.
     */
    public function testRequiredMetricsDistinguishMissingValuesFromZero(): void
    {
        $network = $this->metadata + ['attempts' => 0, 'tor_conflicts' => 0, 'unknown' => 0];
        self::assertTrue(SnapshotValidator::valid('network', self::QUERY, $network));
        $window = ['from' => '2026-12-10T09:00:00Z', 'to' => '2026-12-10T10:00:00Z'];
        $counters = $this->connection($network)->reports->network($window);
        self::assertSame('network', $counters->report);
        self::assertSame(['attempts' => 0, 'tor_conflicts' => 0, 'unknown' => 0], $counters->counters);
        unset($network['unknown']);
        self::assertFalse(SnapshotValidator::valid('network', self::QUERY, $network));

        $usage = $this->metadata + [
            'units' => 0,
            'receipts' => 0,
            'balance' => ['available' => null, 'shared' => true],
            'reported_retries' => null,
        ];
        self::assertTrue(SnapshotValidator::valid('usage', self::QUERY, $usage));
        $report = $this->connection($usage)->reports->usage($window);
        self::assertNull($report->reportedRetries);
        self::assertSame(0, $report->units);
        $usage['reported_retries'] = 0;
        self::assertTrue(SnapshotValidator::valid('usage', self::QUERY, $usage));
        $usage['reported_retries'] = -1;
        self::assertFalse(SnapshotValidator::valid('usage', self::QUERY, $usage));
        unset($usage['reported_retries']);
        self::assertFalse(SnapshotValidator::valid('usage', self::QUERY, $usage));
    }

    /**
     * A ready job can contain zero bytes. Every other reply must match the
     * exact bytes and canonical Base64 spelling, even when a permissive
     * decoder would produce the expected data from altered padding bits.
     */
    public function testDownloadsReturnOnlyVerifiedFileBytes(): void
    {
        $id = str_repeat('f', 64);
        $ready = $this->metadata + [
            'export_id' => $id,
            'status' => 'ready',
            'format' => 'csv',
            'expires_at' => '2027-01-01T00:00:00Z',
            'encoding' => 'identity',
            'rows' => 0,
            'bytes' => 1,
            'data_base64' => 'QQ==',
            'sha256' => hash('sha256', 'A'),
        ];

        $queue = new MockHandler();
        $exports = Shield::connect(
            apiKey: str_repeat('t', 48),
            baseUrl: 'https://api.example/s/'.str_repeat('b', 64),
            language: $ready['language'],
            http: new GuzzleClient(['handler' => HandlerStack::create($queue)]),
        )->exports;

        foreach ([
            [['bytes' => 0, 'data_base64' => '', 'sha256' => hash('sha256', '')], ''],
            [[], 'A'],
            [['bytes' => 2], null],
            [['data_base64' => 'QR=='], null],
            [['data_base64' => 'QQ== '], null],
            [['data_base64' => 'Qg=='], null],
            [['data_base64' => 'Q==='], null],
        ] as [$changes, $expected]) {
            $queue->append(new Response(
                200,
                ['X-Shield-Contract' => '2.0', 'Content-Type' => 'application/json'],
                json_encode($changes + $ready, JSON_THROW_ON_ERROR),
            ));

            try {
                $file = $exports->download($id);
                self::assertSame($expected, $file);
            } catch (ShieldException $error) {
                self::assertNull($expected);
                self::assertSame('invalid_response', $error->getMessage());
                self::assertFalse($error->retryable);
            }
        }
    }
}

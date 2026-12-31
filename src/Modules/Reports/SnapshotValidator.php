<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Modules\Checks\Decision;
use IEXExchanger\Shield\Modules\Checks\RiskBands;
use IEXExchanger\Shield\Modules\Exports\ExportReceipt;

/**
 * Check the shared snapshot metadata before dispatching to a report validator.
 * Counters, page progress and detail identifiers depend on the original query.
 * Never expose a plausible document for a different report or assessment.
 *
 * @internal
 */
final class SnapshotValidator
{
    /**
     * Named totals required for each aggregate operation. CounterReport selects
     * these verified counters from the response using the same contract table.
     */
    public const array REQUIRED_COUNTERS = [
        'registrations' => [
            'signups', 'created', 'accounts', 'unlinked_creations', 'activated',
            'verified', 'useful', 'abuse', 'reversed', 'mature', 'mature_unknown',
            'verified_abuse', 'mature_1d', 'mature_unknown_1d', 'mature_30d',
            'mature_unknown_30d', 'privilege_checks', 'privilege_allowed',
        ],
        'mail' => [
            'attempts', 'disposable', 'alias_measured', 'multiple_variants',
            'verification_expected', 'verified', 'send_attempts', 'sent', 'delivered',
            'bounced', 'hard_bounce', 'soft_bounce', 'complaints', 'unlinked_messages',
        ],
        'network' => ['attempts', 'tor_conflicts', 'unknown'],
        'exchange' => [
            'attempts', 'exchange.created', 'exchange.paid', 'exchange.completed',
            'exchange.expired', 'exchange.cancelled', 'reserve.held', 'reserve.released',
            'expired_then_paid', 'expired_unpaid',
        ],
        'effectiveness' => [
            'attempts', 'immature', 'mature', 'unknown', 'abuse', 'detected',
            'legitimate', 'false_restrictions',
        ],
    ];

    /**
     * Match the snapshot to its original query, then dispatch to the appropriate response
     * schema. Page checks run before any row is returned.
     *
     * @param array<string, mixed> $query
     * @param array<string, mixed> $snapshot
     */
    public static function valid(string $method, array $query, array $snapshot): bool
    {
        if (!self::validMetadata($method, $query, $snapshot)) {
            return false;
        }

        $page = $method === 'changes' || in_array($method, QueryValidator::PAGED_REPORTS, true);

        if (
            ($page || array_key_exists('items', $snapshot))
            && !self::validItems($method, $query, $snapshot)
        ) {
            return false;
        }

        if (str_starts_with($method, 'exports/')) {
            return ExportReceipt::accepts($method, $query, $snapshot);
        }

        if (isset(self::REQUIRED_COUNTERS[$method])) {
            return Fields::counters($snapshot, self::REQUIRED_COUNTERS[$method]);
        }

        return match ($method) {
            'assessment' => self::validAssessment($query, $snapshot),
            'campaign' => ($snapshot['campaign_id'] ?? null) === $query['campaign_id']
                && ReportRows::validCampaignDetail($snapshot),
            'coverage', 'summary' => self::validSummary($method, $query, $snapshot),
            'usage' => Fields::counters($snapshot, ['units', 'receipts'])
                && array_key_exists('reported_retries', $snapshot)
                && ($snapshot['reported_retries'] === null || Fields::validCounter($snapshot['reported_retries']))
                && is_array($snapshot['balance'] ?? null)
                && !array_is_list($snapshot['balance']),
            'catalog' => CatalogValidator::accepts($snapshot),
            default => $page,
        };
    }

    /**
     * Resolve the same unit defaults as the report service. A coverage
     * report may omit comparison data and scope fields, but any published
     * unit, basis or scale must describe the population the caller requested.
     *
     * @param array<string, mixed> $query
     * @param array<string, mixed> $snapshot
     */
    private static function validSummary(string $method, array $query, array $snapshot): bool
    {
        $all = ($query['unit'] ?? null) === 'assessment' || ($query['basis'] ?? null) === 'all';
        $scope = [
            'unit' => $all ? 'assessment' : 'attempt',
            'basis' => $all ? 'all' : 'initial',
            'scale_version' => 'bands-1',
        ];

        foreach ($scope as $field => $expected) {
            if ($method === 'coverage' && !array_key_exists($field, $snapshot)) {
                continue;
            }
            if (($snapshot[$field] ?? null) !== $expected) {
                return false;
            }
        }

        if (!SummaryValidator::accepts($snapshot)) {
            return false;
        }
        if (!array_key_exists('previous', $snapshot)) {
            return $method === 'coverage';
        }

        return is_array($snapshot['previous'])
            && SummaryValidator::accepts($snapshot['previous']);
    }

    /**
     * Require the expected schema, language, snapshot identity and cutoff. Validate any
     * continuation token using the cursor rules for this report.
     *
     * @param array<string, mixed> $query
     * @param array<string, mixed> $snapshot
     */
    private static function validMetadata(string $method, array $query, array $snapshot): bool
    {
        $asOf = Fields::instant($snapshot['as_of'] ?? null);
        $until = Fields::instant($snapshot['data_until'] ?? null);

        return ($snapshot['schema_version'] ?? null) === 'reports-1'
            && ($snapshot['language'] ?? null) === $query['language']
            && ($snapshot['accuracy'] ?? null) === 'exact'
            && Fields::validId($snapshot['snapshot_id'] ?? null)
            && $asOf && $until && $until <= $asOf
            && (!array_key_exists('next_cursor', $snapshot)
                || QueryValidator::cursor($snapshot['next_cursor'], $method === 'changes'));
    }

    /**
     * Bound the response by the requested page size. Validate each item before passing a
     * change feed to its ordering checks.
     *
     * @param array<string, mixed> $query
     * @param array<string, mixed> $snapshot
     */
    private static function validItems(string $method, array $query, array $snapshot): bool
    {
        $items = $snapshot['items'] ?? null;
        $limit = $query['page_size'] ?? QueryValidator::DEFAULT_PAGE_SIZE;

        if (!is_array($items) || !array_is_list($items) || count($items) > $limit) {
            return false;
        }

        if ($method === 'changes') {
            return ChangeFeed::accepts($query['cursor'] ?? null, $items, $snapshot);
        }

        if (isset($snapshot['next_cursor']) && $snapshot['next_cursor'] === ($query['cursor'] ?? null)) {
            return false;
        }

        foreach ($items as $row) {
            if (!self::isRow($row) || !ReportRows::accepts($method, $query, $row)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Page items, related steps and evidence entries are records with named
     * fields. Numeric lists cannot stand in for individual records.
     */
    private static function isRow(mixed $row): bool
    {
        return is_array($row) && !array_is_list($row);
    }

    /**
     * A disabled or inapplicable check never contributes to the known total.
     * The lists describe separate causes of missing or outdated measurements,
     * and their lengths do not have to add up to the number of unknown checks.
     */
    private static function validQuality(mixed $quality): bool
    {
        return Fields::counters($quality, ['known', 'applicable'])
            && $quality['known'] <= $quality['applicable']
            && is_bool($quality['tor_conflict'] ?? null)
            && is_bool($quality['campaign_truncated'] ?? null)
            && Fields::validList($quality['missing'] ?? null, Fields::validText(...))
            && Fields::validList($quality['unavailable'] ?? null, Fields::validText(...))
            && Fields::validList($quality['stale'] ?? null, Fields::validText(...));
    }

    /**
     * Events belong to an attempt, so another step can have a different
     * assessment ID. An operator annotation carries an explicit null ID.
     * Treat omitted fields as a broken receipt even for nullable values.
     * Keep the event time separate from the server's ingestion time.
     */
    private static function validTimelineEvent(mixed $event): bool
    {
        if (!is_array($event)
            || !Fields::validText($event['type'] ?? null)
            || Fields::instant($event['at'] ?? null) === null
            || Fields::instant($event['recorded_at'] ?? null) === null
            || !array_key_exists('assessment_id', $event)
            || !array_key_exists('source', $event)
            || !array_key_exists('applied_decision', $event)
        ) {
            return false;
        }

        $decision = $event['applied_decision'];

        return ($event['assessment_id'] === null || Fields::validId($event['assessment_id']))
            && ($event['source'] === null || Fields::validText($event['source']))
            && ($decision === null || (is_string($decision) && Decision::tryFrom($decision) !== null));
    }

    /**
     * The timeline belongs to the entire attempt. Related steps have their own
     * evidence and risk breakdown, but must describe the same operation and
     * never repeat the requested assessment or another step.
     *
     * @param array<string, mixed> $query
     * @param array<string, mixed> $detail
     */
    private static function validAssessment(array $query, array $detail): bool
    {
        if (
            ($detail['assessment_id'] ?? null) !== $query['assessment_id']
            || !self::validStep($detail)
            || !is_array($detail['related_steps'] ?? null)
            || !array_is_list($detail['related_steps'])
            || !Fields::validList($detail['timeline'] ?? null, self::validTimelineEvent(...))
            || count($detail['timeline']) > 5000
        ) {
            return false;
        }

        $seen = [$detail['assessment_id'] => true];

        foreach ($detail['related_steps'] as $step) {
            if (
                !is_array($step)
                || !self::validStep($step)
                || $step['attempt_id'] !== $detail['attempt_id']
                || $step['action'] !== $detail['action']
                || isset($seen[$step['assessment_id']])
            ) {
                return false;
            }
            $seen[$step['assessment_id']] = true;
        }

        return true;
    }

    /**
     * Validate the fields shared by the requested decision and every follow-up.
     * A later measurement can legitimately have a different score or no score.
     *
     * @param array<string, mixed> $detail
     */
    private static function validStep(array $detail): bool
    {
        if (
            !ReportRows::validIdentity($detail)
            || !Fields::validText($detail['message'] ?? null)
            || !Fields::validList($detail['evidence'] ?? null, self::isRow(...))
            || !self::validQuality($detail['data_quality'] ?? null)
        ) {
            return false;
        }

        /*
         * Use the same band boundaries for live and historical assessments. Missing evidence
         * must not be displayed as a measured zero.
         */
        if (!isset($detail['primary_category'])) {
            unset($detail['primary_category']);
        }

        return RiskBands::valid($detail);
    }
}

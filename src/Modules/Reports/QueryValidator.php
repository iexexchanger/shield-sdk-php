<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use DateTimeZone;
use IEXExchanger\Shield\Core\Validation\Fields;

/**
 * Validate report selection and field combinations before delivery.
 * A period, cursor or projection only makes sense on the methods that
 * accept it. Rejecting an incompatible query avoids a misleading result.
 *
 * @internal
 */
final class QueryValidator
{
    /**
     * Default number of records requested when a caller omits page_size. Response validation
     * applies the same limit to prevent oversized pages.
     */
    public const int DEFAULT_PAGE_SIZE = 50;

    /**
     * Largest number of rows supported in one bounded response. The same ceiling applies to
     * historical pages and change feed batches.
     */
    public const int MAX_PAGE_SIZE = 200;

    /**
     * Maximum number of ordered grouping dimensions in one breakdown. Additional dimensions
     * would change the interpretation of the returned labels.
     */
    public const int MAX_GROUP_BY = 2;

    /**
     * Operations whose continuation tokens belong to a frozen snapshot. The incremental
     * change feed has a separate cursor format and lifetime.
     */
    public const array PAGED_REPORTS = ['attempts', 'campaigns', 'timeseries', 'breakdown'];

    /**
     * Operations that accept a period or a single detail identifier. Catalog reads, change
     * feeds and export commands each follow their own query schema.
     */
    private const array REPORTS = [
        ...self::PAGED_REPORTS, 'summary', 'assessment', 'campaign', 'registrations',
        'mail', 'network', 'exchange', 'coverage', 'effectiveness', 'usage',
    ];

    /**
     * Supported names for report filters and grouping keys. The list excludes raw addresses
     * so report requests can use classifications without sending visitor data.
     */
    private const array DIMENSIONS = [
        'action', 'stage', 'step', 'channel', 'route', 'mode', 'sdk_version', 'scale_version',
        'policy_version', 'decision', 'applied_decision', 'outcome', 'category', 'provider', 'network',
        'campaign_id', 'assessment_status', 'risk_band', 'reason', 'abuse_status',
    ];

    /**
     * Common names accepted after extracting operation-specific options. Rejecting extra
     * fields keeps unrelated settings out of the report selection.
     */
    private const array QUERY_FIELDS = [
        'from', 'to', 'timezone', 'unit', 'basis', 'interval', 'filters', 'group_by', 'include',
    ];

    /**
     * Summary measurements available for projection. Time series validation uses the
     * requested names to distinguish omitted sections from malformed ones.
     */
    public const array SECTIONS = ['coverage', 'risk_bands', 'application', 'outcomes'];

    /**
     * Check the cursor for the requested report family. Incremental change positions and
     * opaque snapshot cursors are not interchangeable.
     */
    public static function cursor(mixed $value, bool $changes): bool
    {
        $pattern = $changes
            ? '/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/D'
            : '/^[a-f0-9]{128}$/D';

        return is_string($value) && preg_match($pattern, $value) === 1;
    }

    /**
     * Choose the schema from the report operation. Reject unrelated fields before encoding
     * so a filter never silently changes the measurement scope.
     *
     * @param array<string, mixed> $query
     */
    public static function valid(string $name, array $query): bool
    {
        if (!Fields::validLanguage($query['language'] ?? null) || in_array(null, $query, true)) {
            return false;
        }
        unset($query['language']);

        return match ($name) {
            'catalog' => $query === [],
            'exports/status', 'exports/download', 'exports/cancel' =>
                count($query) === 1 && Fields::validDigest($query['export_id'] ?? null),
            'exports/create' => self::validExport($query),
            default => self::validPage($name, $query),
        };
    }

    /**
     * Validate the selected report and export format together. An export covers the complete
     * result, so a page size or cursor has no meaning here.
     *
     * @param array<string, mixed> $query
     */
    private static function validExport(array $query): bool
    {
        $report = $query['report'] ?? null;

        if (!is_string($report) || !in_array($query['format'] ?? null, ['csv', 'jsonl'], true)) {
            return false;
        }
        /*
         * An export covers the complete interval. Leave pagination fields in the query so that
         * the shared validator rejects them.
         */
        unset($query['format'], $query['report']);

        return self::validReport($report, $query);
    }

    /**
     * Check the requested page size and cursor before applying filters. A change feed
     * follows its checkpoint and does not accept ordinary snapshot filters.
     *
     * @param array<string, mixed> $query
     */
    private static function validPage(string $name, array $query): bool
    {
        $size = $query['page_size'] ?? self::DEFAULT_PAGE_SIZE;

        if (!is_int($size) || $size < 1 || $size > self::MAX_PAGE_SIZE) {
            return false;
        }

        if (isset($query['cursor']) && !self::cursor($query['cursor'], $name === 'changes')) {
            return false;
        }
        unset($query['page_size'], $query['cursor']);

        return $name === 'changes' ? $query === [] : self::validReport($name, $query);
    }

    /**
     * Require the exact object identifier for a detail lookup. Aggregate queries instead
     * specify the reporting window and optional dimensions.
     *
     * @param array<string, mixed> $query
     */
    private static function validReport(string $name, array $query): bool
    {
        if (!in_array($name, self::REPORTS, true)) {
            return false;
        }

        $single = in_array($name, ['assessment', 'campaign'], true);

        if ($single) {
            $id = $name.'_id';

            if (!Fields::validId($query[$id] ?? null)) {
                return false;
            }
            unset($query[$id]);
        }

        return array_diff(array_keys($query), self::QUERY_FIELDS) === []
            && self::validWindow($query, $single)
            && self::validUnit($name, $query['unit'] ?? null, $query['basis'] ?? null)
            && self::selection($query['group_by'] ?? [], self::DIMENSIONS, self::MAX_GROUP_BY)
            && self::selection($query['include'] ?? [], self::SECTIONS, count(self::SECTIONS))
            && self::validFilters($name, $query['filters'] ?? null);
    }

    /**
     * Check whether the selected report counts attempts or individual assessments. Follow-up
     * steps are meaningful only when the requested unit supports them.
     */
    private static function validUnit(string $name, mixed $unit, mixed $basis): bool
    {
        if (
            !in_array($unit, [null, 'attempt', 'assessment'], true)
            || !in_array($basis, [null, 'initial', 'all'], true)
        ) {
            return false;
        }

        if ($unit !== 'assessment' && $basis !== 'all') {
            return true;
        }

        return $unit !== 'attempt' && $basis !== 'initial'
            && in_array($name, ['summary', 'breakdown', 'timeseries', 'assessment', 'coverage'], true);
    }

    /**
     * Accept only known dimensions and nonempty selections. Billing usage has its own scope
     * and cannot be narrowed by an attempt filter.
     */
    private static function validFilters(string $name, mixed $filters): bool
    {
        if ($filters === null) {
            return true;
        }
        /*
         * Usage reflects billing receipts rather than filtered attempts. Extra filters would
         * produce a misleading comparison against the ledger.
         */
        if ($name === 'usage' || !is_array($filters) || array_is_list($filters)) {
            return false;
        }

        foreach ($filters as $key => $values) {
            if (
                !in_array($key, self::DIMENSIONS, true)
                || $values === []
                || !self::selection($values, null, 20)
            ) {
                return false;
            }
        }

        return true;
    }

    /**
     * Count calendar dates in the requested time zone. A daylight saving transition can
     * change elapsed hours without changing the number of reporting days.
     *
     * @param array<string, mixed> $query
     */
    private static function validWindow(array $query, bool $single): bool
    {
        $zone = $query['timezone'] ?? 'UTC';
        $days = match ($query['interval'] ?? 'day') {
            'day' => 90,
            'hour' => 31,
            'minute' => 1,
            default => 0,
        };
        if (
            !$days
            || !is_string($zone)
            || strlen($zone) > 72
            || !in_array($zone, DateTimeZone::listIdentifiers(DateTimeZone::ALL_WITH_BC), true)
        ) {
            return false;
        }

        if ($single && !isset($query['from']) && !isset($query['to'])) {
            return true;
        }

        $from = Fields::instant($query['from'] ?? null);
        $to = Fields::instant($query['to'] ?? null);

        /*
         * Count local calendar days instead of elapsed seconds. Daylight saving transitions
         * may shorten or lengthen a valid day.
         */
        return $from && $to && $from < $to
            && $to <= $from->setTimezone(new DateTimeZone($zone))->modify('+'.$days.' days');
    }

    /**
     * Verify list shape and maximum size before checking individual values. Repeated
     * selections would make the query ambiguous and are rejected.
     *
     * @param list<string>|null $allowed
     */
    private static function selection(mixed $list, ?array $allowed, int $limit): bool
    {
        if (!is_array($list) || !array_is_list($list) || count($list) > $limit) {
            return false;
        }

        $seen = [];

        foreach ($list as $value) {
            if (!is_string($value) || $value === '' || strlen($value) > 128 || isset($seen[$value])
                || preg_match('/^\s|\s$|[\p{Cc}@]/uD', $value) !== 0 || filter_var($value, FILTER_VALIDATE_IP)
                || ($allowed !== null && !in_array($value, $allowed, true))) {
                return false;
            }
            $seen[$value] = true;
        }

        return true;
    }
}

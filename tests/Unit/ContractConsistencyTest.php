<?php

declare(strict_types=1);

use IEXExchanger\Shield\Core\Protocol\CommandSchema;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Modules\Reports\SnapshotValidator;
use IEXExchanger\Shield\Modules\Reports\SummaryValidator;
use PHPUnit\Framework\TestCase;

/**
 * Start from the published examples and alter one condition at a time.
 * A syntactically valid response can still contain contradictory measurements
 * or omit the fields needed to identify the original assessment.
 */
final class ContractConsistencyTest extends TestCase
{
    /**
     * A PHP empty array becomes a JSON list. A signal group must be an
     * object, so callers with no observations should omit the group.
     */
    public function testSignalGroupsNeedAnObjectAndNonEmptyIdentifiers(): void
    {
        foreach (['network', 'exchange', 'actor', 'email'] as $name) {
            self::assertFalse(CommandSchema::accepts(Operation::Assess, [$name => []]), $name);
        }

        self::assertFalse(CommandSchema::accepts(Operation::IPCheck, ['network' => ['ip' => '']]));
        self::assertFalse(CommandSchema::accepts(Operation::EmailCheck, ['email' => ['address' => '']]));
        self::assertTrue(CommandSchema::accepts(Operation::Assess, ['actor' => ['type' => 'guest']]));
    }

    /**
     * OpenAPI limits the raw field by Unicode code points. Each mailbox
     * symbol occupies four UTF-8 bytes, so a byte limit would discard the
     * boundary case before the server can evaluate the address itself.
     */
    public function testAddressLengthUsesUnicodeCodePoints(): void
    {
        $suffix = '@example.test';
        $boundary = str_repeat("\u{1F4E8}", 4096 - strlen($suffix)).$suffix;

        self::assertTrue(CommandSchema::accepts(Operation::EmailCheck, ['email' => ['address' => $boundary]]));
        self::assertFalse(CommandSchema::accepts(Operation::EmailCheck, ['email' => ['address' => 'a'.$boundary]]));
        self::assertFalse(CommandSchema::accepts(Operation::EmailCheck, ['email' => ['address' => "\xFF".$suffix]]));
    }

    /**
     * A complete reporting period must reconcile its denominator and
     * numerator. An incomplete period may expose partial totals without
     * making any claim about the percentage for the entire period.
     */
    public function testCoverageDistinguishesReconciledAndUnavailableRatios(): void
    {
        $example = json_decode(
            file_get_contents(__DIR__.'/../fixtures/api/examples/reports.json'),
            true,
            flags: JSON_THROW_ON_ERROR,
        );
        $summary = $example['response'];
        self::assertTrue(SummaryValidator::accepts($summary));

        $summary['coverage']['reconciled_eligible'] = $summary['coverage']['eligible'];
        $summary['coverage']['reconciled_assessed'] = $summary['coverage']['assessed'];
        self::assertTrue(SummaryValidator::accepts($summary));

        foreach ([
            ['reconciled_assessed' => 500, 'ratio' => 0.5],
            ['outside_windows' => 1],
            ['reconciled_assessed' => 961, 'eligible' => null, 'ratio' => null],
            ['eligible' => 0, 'reconciled_eligible' => 0, 'ratio' => null],
        ] as $changes) {
            $invalid = $summary;
            $invalid['coverage'] = $changes + $summary['coverage'];
            self::assertFalse(SummaryValidator::accepts($invalid));
        }

        $summary['coverage']['reconciled_eligible']++;
        self::assertFalse(SummaryValidator::accepts($summary));
        $summary['coverage']['reconciled_eligible']--;
        $summary['coverage']['ratio'] = 0.5;
        self::assertFalse(SummaryValidator::accepts($summary));

        $summary['coverage']['eligible'] = null;
        $summary['coverage']['ratio'] = null;
        $summary['coverage']['reconciled_assessed'] = 400;
        $summary['coverage']['ratio_reason'] = 'incomplete_windows';
        self::assertTrue(SummaryValidator::accepts($summary));
        $invalid = $summary;
        $invalid['coverage']['ratio_reason'] = 'unknown';
        self::assertFalse(SummaryValidator::accepts($invalid));
        $invalid = $summary;
        $invalid['coverage']['retries'] = -1;
        self::assertFalse(SummaryValidator::accepts($invalid));

        $summary['outcomes']['known'] = $summary['outcomes']['confirmed_abuse'];
        self::assertTrue(SummaryValidator::accepts($summary));
        $summary['outcomes']['known']--;
        self::assertFalse(SummaryValidator::accepts($summary));
    }

    /**
     * A missing primary category and an explicit null have distinct wire
     * meanings. The detail also needs a valid decision and enough applicable
     * checks to account for every reported measurement.
     */
    public function testAssessmentIdentityAndMeasurementsMustBeComplete(): void
    {
        $example = json_decode(
            file_get_contents(__DIR__.'/../fixtures/sdk/report-details-contract.json'),
            true,
            flags: JSON_THROW_ON_ERROR,
        );
        $detail = $example['metadata'] + $example['assessment'];
        $query = ['language' => $detail['language'], 'assessment_id' => $detail['assessment_id']];
        self::assertTrue(SnapshotValidator::valid('assessment', $query, $detail));

        $required = [
            'primary_category', 'attempt_id', 'action', 'message',
            'decision', 'evaluated_at', 'evidence', 'related_steps', 'timeline',
        ];

        foreach ($required as $field) {
            $invalid = $detail;
            unset($invalid[$field]);
            self::assertFalse(SnapshotValidator::valid('assessment', $query, $invalid), $field);
        }

        $event = $detail['timeline'][0];

        foreach (array_keys($event) as $field) {
            $incomplete = $event;
            unset($incomplete[$field]);
            $invalid = ['timeline' => [$incomplete]] + $detail;
            self::assertFalse(SnapshotValidator::valid('assessment', $query, $invalid), $field);
        }

        foreach ([
            ['type' => ''],
            ['at' => 'yesterday'],
            ['recorded_at' => false],
            ['assessment_id' => []],
            ['source' => 42],
            ['applied_decision' => 'unknown'],
        ] as $patch) {
            $invalid = ['timeline' => [$patch + $event]] + $detail;
            self::assertFalse(SnapshotValidator::valid('assessment', $query, $invalid));
        }

        $related = ['timeline' => [['assessment_id' => 'check_1'] + $event]] + $detail;
        self::assertTrue(SnapshotValidator::valid('assessment', $query, $related));
        self::assertTrue(SnapshotValidator::valid('assessment', $query, ['timeline' => []] + $detail));
        self::assertFalse(SnapshotValidator::valid('assessment', $query, [
            'timeline' => array_fill(0, 5001, $event),
        ] + $detail));

        $invalid = ['decision' => 'unknown'] + $detail;
        self::assertFalse(SnapshotValidator::valid('assessment', $query, $invalid));
        $invalid = $detail;
        $invalid['data_quality']['missing'] = [''];
        self::assertFalse(SnapshotValidator::valid('assessment', $query, $invalid));
        $detail['data_quality']['known'] = $detail['data_quality']['applicable'] + 1;
        self::assertFalse(SnapshotValidator::valid('assessment', $query, $detail));
    }

    /**
     * A consumer may fetch one page without using the SDK iterator. Its
     * next request must still advance instead of repeating the same page.
     */
    public function testOrdinaryPageMustAdvanceItsCursor(): void
    {
        $example = json_decode(
            file_get_contents(__DIR__.'/../fixtures/sdk/report-details-contract.json'),
            true,
            flags: JSON_THROW_ON_ERROR,
        );
        $snapshot = $example['metadata'];
        $query = ['language' => $snapshot['language'], 'cursor' => str_repeat('a', 128)];
        $snapshot['items'] = [$example['assessment']];
        $snapshot['next_cursor'] = $query['cursor'];
        self::assertFalse(SnapshotValidator::valid('attempts', $query, $snapshot));
        unset($snapshot['next_cursor']);
        self::assertTrue(SnapshotValidator::valid('attempts', $query, $snapshot));
    }
}

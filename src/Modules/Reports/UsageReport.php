<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use SensitiveParameter;

/**
 * Reconcile assessment receipts and charged units with the billing ledger. Retry telemetry
 * comes from the application and can be unavailable for the same period.
 */
final readonly class UsageReport
{
    /**
     * Read the counters and the balance visible to this reporting grant. A connected
     * partner can receive a shared balance with no available amount.
     *
     * @param array<string, mixed> $balance
     */
    private function __construct(
        /**
         * Reporting cutoff for the usage totals. Compare this time with the latest receipt
         * included in the local ledger.
         */
        public ReportSnapshot $snapshot,

        /**
         * Chargeable units recorded for the report period. The count can differ from the
         * number of accepted receipts.
         */
        public int $units,

        /**
         * Assessment receipts recorded in the period. Reusing a request key after a
         * delivery failure does not create an additional receipt.
         */
        public int $receipts,

        /**
         * Additional submissions observed by the reporting integration. Null means there
         * was no corresponding retry telemetry.
         */
        public ?int $reportedRetries,

        /**
         * Plan-specific balance fields visible to this grant. A null available amount
         * indicates that the reporting connection cannot determine the remaining units.
         */
        public array $balance,
    ) {
    }

    /**
     * Preserve the distinction between an unknown retry count and a period with no retries.
     * Balance attributes vary with the billing plan and access scope.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            snapshot: ReportSnapshot::fromValidated($data),
            units: $data['units'],
            receipts: $data['receipts'],
            reportedRetries: $data['reported_retries'] ?? null,
            balance: $data['balance'],
        );
    }
}

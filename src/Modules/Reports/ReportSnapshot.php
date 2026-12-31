<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use DateTimeImmutable;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * Identify one consistent view of the reporting data. A snapshot can span several pages.
 * Each page carries its own response document and shares the same cutoff with its siblings.
 */
final readonly class ReportSnapshot
{
    /**
     * Keep the report identity, observation times and language together. The private
     * document retains extension fields without exposing individual customer records in a
     * routine object dump.
     */
    private function __construct(
        /**
         * Reporting schema used to interpret this document. Its version changes
         * independently of the PHP package and the project policy.
         */
        public string $schemaVersion,

        /**
         * Server identifier shared by every page of a frozen result. A continuation with a
         * different identifier belongs to another snapshot.
         */
        public string $snapshotId,

        /**
         * Instant at which Shield took this view of the project. Later publications can
         * change a subsequent query even for an identical period.
         */
        public DateTimeImmutable $asOf,

        /**
         * Cutoff for records included in the response. It can precede the snapshot time
         * when the requested reporting period has already closed.
         */
        public DateTimeImmutable $dataUntil,

        /**
         * Language of the returned messages. Stable identifiers and reason codes retain
         * their protocol spelling across translations.
         */
        public string $language,

        /**
         * Accuracy declared by the reporting service. The current validator admits exact
         * snapshots so totals can be reconciled with the application ledger.
         */
        public string $accuracy,

        /**
         * Original response fields for this page, including server extensions. Keep the
         * document out of ordinary diagnostics because it may contain customer activity.
         */
        private SensitiveParameterValue $source,
    ) {
    }

    /**
     * Read metadata common to all validated reports and export receipts. Parse both
     * timestamps independently because a closed reporting window can end before the server
     * produces its snapshot.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            schemaVersion: $data['schema_version'],
            snapshotId: $data['snapshot_id'],
            asOf: new DateTimeImmutable($data['as_of']),
            dataUntil: new DateTimeImmutable($data['data_until']),
            language: $data['language'],
            accuracy: $data['accuracy'],
            source: new SensitiveParameterValue($data),
        );
    }

    /**
     * Read the verified fields for private reconciliation or measurements introduced by
     * a newer server. Treat the result as confidential reporting data. Avoid logging the
     * document or returning it directly from a customer-facing controller.
     *
     * @return array<string, mixed> Original decoded fields of this response only.
     */
    public function document(): array
    {
        return $this->source->getValue();
    }
}

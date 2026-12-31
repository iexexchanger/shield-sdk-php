<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Exports;

use DateTimeImmutable;
use IEXExchanger\Shield\Modules\Reports\ReportSnapshot;
use SensitiveParameter;

/**
 * Describe a single export at the time of creation, polling or
 * cancellation. Keep the job identifier when requesting a new status
 * because a snapshot represents only one point in its lifecycle.
 */
final readonly class ExportJob
{
    /**
     * Associate the job state with the original file format and expiry. Only a ready job
     * carries the metadata needed to read the completed file.
     */
    private function __construct(
        /**
         * Report snapshot that observed this job. A later poll can return a new observation
         * time even though the job identifier stays the same.
         */
        public ReportSnapshot $snapshot,

        /**
         * Opaque handle assigned to the export. Supply this value to the same connection
         * when polling, downloading or cancelling the job.
         */
        public string $exportId,

        /**
         * Current state reported by Shield. A queued job can still change state, while a
         * ready job has a complete file manifest.
         */
        public string $status,

        /**
         * Requested record layout, either csv or jsonl. Choose the record parser after
         * applying any compression described by the manifest.
         */
        public string $format,

        /**
         * Absolute deadline supplied by the export service. Polling the job leaves the
         * original download deadline unchanged.
         */
        public DateTimeImmutable $expiresAt,

        /**
         * File metadata available when the export is ready. A null value indicates that
         * this response cannot be used to plan a download.
         */
        public ?ExportManifest $manifest,
    ) {
    }

    /**
     * Project the verified job receipt into its state and optional file manifest. File
     * bytes remain exclusive to the download operation.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            snapshot: ReportSnapshot::fromValidated($data),
            exportId: $data['export_id'],
            status: $data['status'],
            format: $data['format'],
            expiresAt: new DateTimeImmutable($data['expires_at']),
            manifest: $data['status'] === 'ready' ? ExportManifest::fromValidated($data) : null,
        );
    }
}

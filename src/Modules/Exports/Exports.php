<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Exports;

use IEXExchanger\Shield\Core\Protocol\Dispatcher;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\ShieldException;

/**
 * Manage server-side file exports through a reporting connection.
 *
 * Retain the creation and cancellation keys until each command has been
 * acknowledged. Reuse a key only for a retry of the same command.
 */
final readonly class Exports
{
    /**
     * Bind export jobs to the reporting grant of the parent Shield
     * connection. The module retains no job ID, so polling two exports
     * from one worker cannot mix their state.
     *
     * @internal Obtain this module from Shield.
     */
    public function __construct(
        /**
         * Authenticated reporting connection used throughout the job lifecycle.
         * Individual job identifiers remain with the application that owns them.
         */
        private Dispatcher $dispatcher,
    ) {
    }

    /**
     * Submit the entire selection for export without a page cursor.
     * Persist the key with the exact report parameters before sending.
     * Use the returned exportId to poll or cancel this job.
     *
     * @param array<string, mixed> $query Report parameters without cursor or page_size.
     * @param 'csv'|'jsonl' $format File format requested from the server.
     * @param string $key Caller-owned idempotency key for this export.
     *
     * @throws ShieldException If the request is invalid or the job cannot be confirmed.
     */
    public function create(
        string $report,
        #[\SensitiveParameter]
        array $query,
        string $format,
        string $key,
    ): ExportJob {
        $options = ['report' => $report, 'format' => $format];

        $data = $this->dispatcher->send(Operation::ReportsExportsCreate, $options + $query, $key);

        return ExportJob::fromValidated($data);
    }

    /**
     * Read the latest job metadata without transferring file bytes.
     * Wait for completion before download and inspect the declared
     * encoding before passing the result to a CSV or JSONL reader.
     *
     * @throws ShieldException If the job cannot be retrieved or verified.
     */
    public function status(string $exportId): ExportJob
    {
        $data = $this->dispatcher->send(Operation::ReportsExportsStatus, ['export_id' => $exportId]);

        return ExportJob::fromValidated($data);
    }

    /**
     * Download the exact file bytes after checking size and SHA-256.
     *
     * Read the encoding from status() before decoding a gzip payload.
     * The checksum covers the file as delivered, before decompression.
     *
     * @throws ShieldException If the job is not ready, the request fails or the file is invalid.
     */
    public function download(string $exportId): string
    {
        $download = $this->dispatcher->send(Operation::ReportsExportsDownload, ['export_id' => $exportId]);

        return $download['file'];
    }

    /**
     * Request cancellation for one job. A retry must use the same
     * cancellation key, distinct from the creation key. Inspect the
     * returned job state because completion may have raced this request.
     *
     * @throws ShieldException If the cancellation request fails or its response is invalid.
     */
    public function cancel(string $exportId, string $key): ExportJob
    {
        $data = $this->dispatcher->send(Operation::ReportsExportsCancel, ['export_id' => $exportId], $key);

        return ExportJob::fromValidated($data);
    }
}

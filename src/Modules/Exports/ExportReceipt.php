<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Exports;

use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\ShieldException;
use SensitiveParameter;

/**
 * Verify an export against its job identifier and format. Separate file validation from
 * ordinary report pagination so a status response cannot deliver content.
 *
 * @internal
 */
final class ExportReceipt
{
    /**
     * Largest accepted file size in bytes before decompression. This bounds the binary
     * allocation independently of the larger Base64 representation.
     */
    private const int MAX_EXPORT_BYTES = 8_388_608;

    /**
     * Bind the status to the requested job and format. Only the download operation may carry
     * file content and only after the job is ready.
     *
     * @param array<string, mixed> $query
     * @param array<string, mixed> $response
     */
    public static function accepts(string $method, array $query, array $response): bool
    {
        $id = $response['export_id'] ?? null;
        $status = $response['status'] ?? null;
        $format = $response['format'] ?? null;

        if (
            !Fields::validDigest($id)
            || (isset($query['export_id']) && $query['export_id'] !== $id)
            || !in_array($format, ['csv', 'jsonl'], true)
            || (isset($query['format']) && $query['format'] !== $format)
            || !Fields::instant($response['expires_at'] ?? null)
            || !in_array($status, ['queued', 'ready', 'cancelled', 'failed'], true)
        ) {
            return false;
        }

        /*
         * The cancellation endpoint confirms removal in the same transaction.
         * A successful poll for the same job does not acknowledge a cancellation.
         */
        if ($method === 'exports/cancel' && $status !== 'cancelled') {
            return false;
        }

        if ($status !== 'ready') {
            $fileFields = ['data_base64', 'rows', 'bytes', 'sha256', 'encoding'];

            return $method !== 'exports/download'
                && array_intersect($fileFields, array_keys($response)) === [];
        }

        if (!self::validManifest($response)) {
            return false;
        }

        if ($method !== 'exports/download') {
            return !array_key_exists('data_base64', $response);
        }

        return is_string($response['data_base64'] ?? null);
    }

    /**
     * Require a complete manifest for every ready job. Check the byte limit
     * before decoding the file to bound the additional allocation.
     *
     * @param array<string, mixed> $response
     */
    private static function validManifest(array $response): bool
    {
        return Fields::counters($response, ['rows', 'bytes'])
            && $response['bytes'] <= self::MAX_EXPORT_BYTES
            && Fields::validDigest($response['sha256'] ?? null)
            && in_array($response['encoding'] ?? null, ['gzip', 'identity'], true);
    }

    /**
     * Return only the binary payload covered by this ready manifest.
     * Check encoded length first to avoid allocating a large buffer for a
     * small declared file. A zero-byte export is valid with its own digest.
     *
     * @param array<string, mixed> $response Snapshot checked by accepts().
     *
     * @throws ShieldException If the body is incomplete or has a different digest.
     */
    public static function download(#[SensitiveParameter] array $response, string $language): string
    {
        $encoded = $response['data_base64'];
        $size = $response['bytes'];

        if (strlen($encoded) !== 4 * intdiv($size + 2, 3)) {
            throw new ShieldException('invalid_response', language: $language);
        }

        $file = base64_decode($encoded, true);

        if (
            $file === false
            || strlen($file) !== $size
            || base64_encode($file) !== $encoded
            || !hash_equals($response['sha256'], hash('sha256', $file))
        ) {
            throw new ShieldException('invalid_response', language: $language);
        }

        return $file;
    }
}

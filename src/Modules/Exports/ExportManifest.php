<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Exports;

use SensitiveParameter;

/**
 * Describe the completed file before download. The byte count and checksum refer to the
 * original representation, including compression when the server selected gzip.
 */
final readonly class ExportManifest
{
    /**
     * Keep the row count and binary metadata together so a worker can choose its reader
     * before opening the downloaded content.
     */
    private function __construct(
        /**
         * Number of report records written to the file. A completed export can contain zero
         * records when no rows matched the selection.
         */
        public int $rows,

        /**
         * Length of the delivered file in bytes before any decompression. Base64 transport
         * overhead is excluded from this count.
         */
        public int $bytes,

        /**
         * Lowercase hexadecimal SHA-256 digest of the delivered bytes. Compare it with the
         * file before transforming line endings or decompressing.
         */
        public string $sha256,

        /**
         * Transport representation of the file. Decode gzip when specified and pass an
         * identity representation directly to the selected format reader.
         */
        public string $encoding,
    ) {
    }

    /**
     * Capture the manifest that accompanies a ready job. The download path independently
     * verifies the file against the receipt for that transfer.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            rows: $data['rows'],
            bytes: $data['bytes'],
            sha256: $data['sha256'],
            encoding: $data['encoding'],
        );
    }
}

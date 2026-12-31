<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Http;

use Psr\Http\Message\ResponseInterface;
use SensitiveParameter;

/**
 * Result of one completed HTTP transfer before protocol interpretation.
 *
 * Content has already passed the decompressed byte limit. Code that
 * interprets status and headers must use these bytes without rereading
 * the original, possibly non-seekable PSR stream.
 *
 * @internal
 */
final readonly class WireResponse
{
    /**
     * Keep the response metadata and bounded body from the same attempt.
     * Neither value may outlive the operation or enter a diagnostic dump.
     */
    public function __construct(
        #[SensitiveParameter]
        public ResponseInterface $metadata,
        #[SensitiveParameter]
        public string $bytes,
    ) {
    }

    /**
     * A rejected response can contain private data. Expose only its size,
     * without invoking any lazy methods of the injected HTTP implementation.
     *
     * @return array{bytes: int}
     */
    public function __debugInfo(): array
    {
        return ['bytes' => strlen($this->bytes)];
    }
}

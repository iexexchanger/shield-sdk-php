<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Http;

use GuzzleHttp\Psr7\FnStream;
use GuzzleHttp\Psr7\Utils;
use LengthException;
use Psr\Http\Message\StreamInterface;
use RuntimeException;

/**
 * Cap decompressed bytes for a single HTTP attempt, including chunked bodies.
 * The sink limits cURL writes. Read the returned stream under the same cap
 * because a Guzzle middleware can supply a response without using the sink.
 *
 * @internal
 */
final class BoundedBody
{
    private readonly int $limit;

    public private(set) bool $overflow = false;

    /**
     * Allocate an independent byte budget for a single attempt. Report downloads need room
     * for the encoded file in addition to the response metadata.
     */
    public function __construct(bool $reports = false)
    {
        /*
         * Exports may contain eight MiB of base64-encoded data plus metadata. Interactive
         * checks keep the smaller response budget.
         */
        $this->limit = $reports ? 12 * 1048576 : 1048576;
    }

    /**
     * Stop Guzzle as soon as a write would overflow the response limit. Remember the
     * overflow separately because middleware can wrap stream exceptions.
     */
    public function sink(): StreamInterface
    {
        $target = Utils::streamFor();

        return FnStream::decorate($target, [
            'write' => function (string $bytes) use ($target): int {
                if ($target->tell() + strlen($bytes) > $this->limit) {
                    $this->overflow = true;

                    throw new LengthException('response_too_large');
                }

                return $target->write($bytes);
            },
        ]);
    }

    /**
     * Check the monotonic deadline before every read. For blocking streams the underlying
     * transport must also enforce its own socket timeout.
     */
    public function read(StreamInterface $body, Deadline $budget): string
    {
        if ($body->isSeekable()) {
            $body->rewind();
        }

        $data = '';
        while (!$body->eof()) {
            $budget->ensureOpen();
            $chunk = $body->read(16384);

            if ($chunk === '') {
                self::ensureEndOfStream($body);
                break;
            }

            if (strlen($data) + strlen($chunk) > $this->limit) {
                $this->overflow = true;

                throw new LengthException('response_too_large');
            }
            $data .= $chunk;
        }

        return $data;
    }

    /**
     * An empty chunk can indicate a stall rather than EOF. Do not treat a truncated
     * receipt as a successfully completed operation.
     */
    private static function ensureEndOfStream(StreamInterface $body): void
    {
        if (!$body->eof()) {
            throw new RuntimeException('read_failed');
        }
    }
}

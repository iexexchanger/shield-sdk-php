<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Http;

use IEXExchanger\Shield\Core\Configuration\Credentials;
use IEXExchanger\Shield\Core\Protocol\Request;
use IEXExchanger\Shield\ShieldException;
use Psr\Http\Message\ResponseInterface;

/**
 * Map a bounded HTTP response to a contract document or a safe local error.
 * An unexpected success status can never stand in for a missing receipt.
 *
 * @internal
 */
final readonly class ResponseDecoder
{
    /**
     * Retain the connection settings to detect credentials reflected in a response. The
     * decoder never stores response data between attempts.
     */
    public function __construct(private Credentials $credentials)
    {
    }

    /**
     * Check the expected status and contract version before exposing the document. A
     * different successful status cannot substitute for a missing receipt.
     *
     * @return array<string, mixed> Decoded fields pending operation-specific validation.
     *
     * @throws ShieldException On a rejected request, malformed record or reflected credential.
     */
    public function decode(
        #[\SensitiveParameter]
        Request $request,
        #[\SensitiveParameter]
        WireResponse $transfer,
    ): array {
        $response = $transfer->metadata;
        $data = $transfer->bytes;
        $language = $request->language;
        $expected = $request->operation->successStatus();

        /*
         * Third-party PSR responses can read metadata lazily. Treat failures here like
         * a malformed response and discard the transport exception, which may include
         * private details. Only the validated status can drive a retry decision.
         */
        try {
            $status = $response->getStatusCode();
            $hint = $status === $expected ? '' : $response->getHeaderLine('Retry-After');
            $valid = $status !== $expected || (
                $response->getHeaderLine('X-Shield-Contract') === '1.0'
                && self::validEnvelope($response, strlen($data))
            );
        } catch (\Throwable) {
            throw new ShieldException('invalid_response', language: $language);
        }

        if (!$valid || $status < 100 || $status > 599) {
            throw new ShieldException('invalid_response', language: $language);
        }

        if ($status !== $expected) {
            if ($status >= 200 && $status < 300) {
                throw new ShieldException('invalid_response', language: $language);
            }

            throw FailureDecoder::decode($status, $data, $hint, $language);
        }

        $result = JsonDocument::decode($data);

        if ($result === null || $this->credentials->reflectedBy($result)) {
            throw new ShieldException('invalid_response', language: $language);
        }

        return $result;
    }

    /**
     * Check the media type and declared byte count. After transparent decompression the
     * wire length no longer measures the returned payload.
     */
    private static function validEnvelope(ResponseInterface $response, int $bytes): bool
    {
        if ($response->hasHeader('Content-Type')) {
            $type = explode(';', $response->getHeaderLine('Content-Type'), 2)[0];
            if (
                count($response->getHeader('Content-Type')) !== 1
                || strtolower(trim($type)) !== 'application/json'
            ) {
                return false;
            }
        }

        if (!$response->hasHeader('Content-Length')) {
            return true;
        }

        $length = trim($response->getHeaderLine('Content-Length'));

        if (!preg_match('/^[0-9]+$/D', $length)) {
            return false;
        }

        $encoding = strtolower(trim($response->getHeaderLine('Content-Encoding')));

        return ($encoding !== '' && $encoding !== 'identity') || (int) $length === $bytes;
    }
}

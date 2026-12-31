<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Http;

use IEXExchanger\Shield\Core\Protocol\Request;
use IEXExchanger\Shield\ShieldException;
use SensitiveParameter;

/**
 * Deliver an immutable request over the project connection.
 *
 * Each attempt gets a fresh PSR request with the same JSON bytes. Only
 * transfer and wire errors affect retries. The protocol dispatcher owns
 * the final interpretation of successful response documents.
 *
 * @internal
 */
final readonly class DeliveryPipeline
{
    /**
     * Pair the sender with the response checks for the same project.
     * Neither retains the previous attempt's stream. The caller can
     * reuse this pipeline across modules and consecutive operations.
     */
    public function __construct(
        private GuzzleTransport $transport,
        private ResponseDecoder $decoder,
    ) {
    }

    /**
     * Retry only a transfer failure or a retryable response from Shield.
     * The shared deadline may stop a retry before its required backoff.
     * The caller then receives the original error and its recovery hints.
     *
     * @return array<string, mixed> A decoded document awaiting operation-specific checks.
     */
    public function deliver(#[SensitiveParameter] Request $request, Deadline $deadline): array
    {
        $unconfirmed = false;

        for ($attempt = 0; ; $attempt++) {
            $deadline->ensureOpen();

            try {
                $response = $this->transport->exchange($request, $deadline);

                return $this->decoder->decode($request, $response);
            } catch (ShieldException $failure) {
                if ($unconfirmed && !$failure->uncertainCommit()) {
                    $failure = $failure->afterUnconfirmedAttempt();
                }

                $deadline->waitForRetry($failure, $attempt);
                $unconfirmed = $failure->uncertainCommit();
            }
        }
    }
}

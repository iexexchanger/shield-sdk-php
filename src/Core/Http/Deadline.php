<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Http;

use IEXExchanger\Shield\ShieldException;

/**
 * Track one monotonic deadline across request creation, transport,
 * response decoding and every wait. Concurrent calls share no timers.
 *
 * @internal
 */
final readonly class Deadline
{
    private const int NANOSECONDS_PER_MILLISECOND = 1_000_000;

    private const int INITIAL_DELAY_MS = 60;

    private const int JITTER_MS = 50;

    private int $deadline;

    /**
     * Start the clock after preparing the payload. The validated connection
     * supplies the maximum number of retries and the total elapsed time.
     */
    public function __construct(
        int $deadlineMs,
        private int $maxRetries,
        private string $language,
    ) {
        $this->deadline = hrtime(true) + $deadlineMs * self::NANOSECONDS_PER_MILLISECOND;
    }

    /**
     * The HTTP client accepts fractional seconds, but cURL rounds the
     * timeout to milliseconds. A zero value could disable the timeout.
     *
     * @throws ShieldException If less than one millisecond remains.
     */
    public function timeoutSeconds(): float
    {
        $remaining = $this->deadline - hrtime(true);

        if ($remaining < self::NANOSECONDS_PER_MILLISECOND) {
            throw new ShieldException('deadline_exceeded', 0, true, language: $this->language);
        }

        return $remaining / 1_000_000_000;
    }

    /**
     * Check the deadline before reading more bytes and before returning a
     * result. A custom transport may return after its configured timeout.
     *
     * @throws ShieldException If a result can no longer be used.
     */
    public function ensureOpen(): void
    {
        if (hrtime(true) >= $this->deadline) {
            throw new ShieldException('deadline_exceeded', 0, true, language: $this->language);
        }
    }

    /**
     * Respect the greater of the server delay and local backoff. Preserve
     * the original error if waiting would consume the remaining budget.
     *
     * @throws ShieldException When another attempt is not permitted.
     */
    public function waitForRetry(ShieldException $error, int $attempt): void
    {
        if ($error->getMessage() === 'transport_failed') {
            $this->ensureOpen();
        }

        if (!$error->retryable || $attempt >= $this->maxRetries) {
            throw $error;
        }

        $backoff = self::INITIAL_DELAY_MS * (2 ** $attempt);
        $delay = max($error->retryAfterMs, $backoff) + random_int(0, self::JITTER_MS);

        if (hrtime(true) + $delay * self::NANOSECONDS_PER_MILLISECOND >= $this->deadline) {
            throw $error;
        }

        usleep($delay * 1000);
    }
}

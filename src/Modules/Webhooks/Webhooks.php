<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Webhooks;

use IEXExchanger\Shield\Core\Http\JsonDocument;
use IEXExchanger\Shield\Core\Validation\Fields;
use SensitiveParameter;
use UnexpectedValueException;

/**
 * Receive Shield subscription and quota notifications or reconcile delivery callbacks from a
 * trusted gateway. Each path has its own signing key and event format. Keep the original
 * request bytes until verification succeeds.
 *
 * @phpstan-type Notification array{schema: 2, project_id: positive-int, type: 'subscription.verify', challenge: string}
 *     |array{
 *         schema: 2, project_id: positive-int, type: 'quota.threshold', month: string,
 *         threshold: int<1, 100>, units: non-negative-int, monthly_quota: positive-int
 *     }
 */
final readonly class Webhooks
{
    /**
     * Maximum absolute difference in seconds between the signed notification time and the
     * receiver's clock. Durable event IDs handle duplicates inside this interval.
     */
    private const int TOLERANCE = 300;

    /**
     * Maximum size in bytes of a Shield notification before decoding. The signature covers
     * the original request body, including whitespace and JSON escapes.
     */
    private const int BODY_LIMIT = 16384;

    /**
     * Authenticate the request and invoke the durable receiver. The callback must atomically
     * store the identifier and event, return false for an accepted duplicate and propagate
     * storage errors so delivery can be retried.
     *
     * @param callable(string, Notification): bool $accept
     *
     * @return Notification|null The authenticated event, or null for a duplicate.
     */
    public function receive(
        #[\SensitiveParameter]
        string $secret,
        int $project,
        string $eventId,
        string $timestamp,
        string $signature,
        #[\SensitiveParameter]
        string $body,
        callable $accept,
    ): ?array {
        if (!preg_match('/^[a-f0-9]{64}$/D', $secret)
            || !preg_match('/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/D', $eventId)
            || !preg_match('/^[1-9][0-9]{9}$/D', $timestamp)
            || abs(time() - (int) $timestamp) > self::TOLERANCE
            || strlen($body) > self::BODY_LIMIT) {
            throw new UnexpectedValueException('invalid_webhook');
        }

        $signed = $timestamp.'.'.$eventId.'.'.$body;
        $expected = 'sha256='.hash_hmac('sha256', $signed, $secret);

        if (!hash_equals($expected, $signature)) {
            throw new UnexpectedValueException('invalid_webhook');
        }

        $event = JsonDocument::decode($body);

        if (($event['project_id'] ?? null) !== $project || !self::validEvent($event)) {
            throw new UnexpectedValueException('invalid_webhook');
        }

        return match ($accept($eventId, $event)) {
            true => $event,
            false => null,
            default => throw new UnexpectedValueException('invalid_webhook_storage_result'),
        };
    }

    /**
     * Return only the verified subscription challenge and the idempotency claim. Use this
     * response only when the receiver deduplicates durably across workers and restarts.
     *
     * @param array<string, mixed> $event Stored notification whose schema must be checked again.
     *
     * @return array{challenge: string, idempotent: true}
     *
     * @throws UnexpectedValueException If the input is not a subscription challenge.
     */
    public function confirmation(array $event): array
    {
        if (($event['type'] ?? null) !== 'subscription.verify' || !self::validEvent($event)) {
            throw new UnexpectedValueException('invalid_webhook');
        }

        return ['challenge' => $event['challenge'], 'idempotent' => true];
    }

    /**
     * Check the common envelope and the closed set of fields permitted for each notification
     * type. Ownership challenges and quota notifications have separate payloads.
     *
     * @param array<string, mixed> $event
     *
     * @phpstan-assert-if-true Notification $event
     */
    private static function validEvent(array $event): bool
    {
        /*
         * A queued event can reach confirmation long after receipt. Recheck its project and
         * schema here and keep the integer ceiling compatible with JavaScript.
         */
        if (
            ($event['schema'] ?? null) !== 2
            || !Fields::validCounter($event['project_id'] ?? null, 1)
        ) {
            return false;
        }

        if (($event['type'] ?? null) === 'subscription.verify') {
            return count($event) === 4
                && is_string($event['challenge'] ?? null)
                && preg_match('/^[a-f0-9]{32}$/D', $event['challenge']) === 1;
        }

        return ($event['type'] ?? null) === 'quota.threshold'
            && count($event) === 7
            && is_string($event['month'] ?? null)
            && preg_match('/^[0-9]{4}-(0[1-9]|1[0-2])$/D', $event['month']) === 1
            && Fields::inRange($event['threshold'] ?? null, 1, 100)
            && Fields::validCounter($event['units'] ?? null)
            && Fields::validCounter($event['monthly_quota'] ?? null, 1);
    }

    /**
     * Verify a normalized callback from the mail gateway using its own signing secret and
     * the original request body. Match message_digest against the stored send and use
     * event_ref to deduplicate callbacks before recording the outcome.
     *
     * @return array{message_digest:string,event_ref:string,occurred_at:int,result:string,code?:string}
     *
     * @throws UnexpectedValueException If the source, signature, age or event content is invalid.
     */
    public function verifyDelivery(
        #[SensitiveParameter]
        string $secret,
        string $installation,
        string $provider,
        string $timestamp,
        #[SensitiveParameter]
        string $signature,
        #[SensitiveParameter]
        string $body,
    ): array {
        return DeliveryWebhook::verify($secret, $installation, $provider, $timestamp, $signature, $body);
    }

    /**
     * Record a private lookup key when a provider acknowledges an outgoing message. Pass the
     * provider's exact external message identifier and the same installation, provider and
     * secret that will be used when verifying the callback.
     */
    public function messageDigest(
        #[SensitiveParameter]
        string $secret,
        string $installation,
        string $provider,
        #[SensitiveParameter]
        string $external,
    ): string {
        return DeliveryWebhook::messageDigest($secret, $installation, $provider, $external);
    }
}

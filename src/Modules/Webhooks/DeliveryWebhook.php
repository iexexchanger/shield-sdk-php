<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Webhooks;

use IEXExchanger\Shield\Core\Http\JsonDocument;
use IEXExchanger\Shield\Core\Validation\Fields;
use SensitiveParameter;
use UnexpectedValueException;

/**
 * Verify normalized events from a trusted mail gateway. The gateway authenticates the
 * original provider signature and account before producing this local envelope.
 *
 * @internal
 */
final class DeliveryWebhook
{
    /**
     * Check the signed timestamp and original body before decoding the delivery record. The
     * five-minute tolerance applies to the signed request, while occurred_at records when
     * the outcome happened. Require an enhanced status code only for a bounce and return
     * scoped references for reconciliation.
     *
     * @return array{message_digest:string,event_ref:string,occurred_at:int,result:string,code?:string}
     *
     * @throws UnexpectedValueException If the source, signature, age or event content is invalid.
     */
    public static function verify(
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
        $prefix = self::prefix($installation, $provider, $secret);

        if (strlen($body) > 4096 || !preg_match('/^[1-9][0-9]{9}$/D', $timestamp)
            || abs(time() - (int) $timestamp) > 300
            || !hash_equals('v1='.hash_hmac('sha256', $prefix.$timestamp."\n".$body, $secret), $signature)) {
            throw new UnexpectedValueException('untrusted_delivery');
        }

        $event = JsonDocument::decode($body);

        if (!is_array($event) || array_diff(array_keys($event), ['event_id', 'message_id', 'result', 'occurred_at', 'code'])
            || !is_string($event['message_id'] ?? null) || !is_string($event['event_id'] ?? null)
            || !is_int($event['occurred_at'] ?? null) || $event['occurred_at'] < 1 || $event['occurred_at'] > time()
            || !in_array($event['result'] ?? null, ['delivered', 'complaint', 'bounce', 'spf', 'dkim', 'dmarc', 'reputation'], true)
            || ($event['result'] === 'bounce') !== array_key_exists('code', $event)
            || ($event['result'] === 'bounce' && (!is_string($event['code']) || !preg_match('/^[45]\.[0-7]\.[0-9]{1,3}$/D', $event['code'])))) {
            throw new UnexpectedValueException('invalid_delivery');
        }

        $result = [
            'message_digest' => self::messageDigest($secret, $installation, $provider, $event['message_id']),
            'event_ref' => self::digest($secret, $prefix.'event:', $event['event_id']),
            'occurred_at' => $event['occurred_at'],
            'result' => $event['result'],
        ];
        if (isset($event['code'])) {
            $result['code'] = $event['code'];
        }

        return $result;
    }

    /**
     * Bind the provider's identifier to its installation and account using the message
     * prefix. This produces the same digest during send acknowledgement and callback
     * processing while keeping the event reference in a separate namespace.
     */
    public static function messageDigest(
        #[SensitiveParameter]
        string $secret,
        string $installation,
        string $provider,
        #[SensitiveParameter]
        string $external,
    ): string {
        return self::digest($secret, self::prefix($installation, $provider, $secret).'message:', $external);
    }

    /**
     * Validate the shared secret and bind the signed envelope to one installation and
     * provider. Preserve the exact line separators used by the sending gateway.
     */
    private static function prefix(
        string $installation,
        string $provider,
        #[SensitiveParameter]
        string $secret,
    ): string {
        if (strlen($secret) < 32 || !Fields::validId($installation) || !Fields::validId($provider)) {
            throw new UnexpectedValueException('invalid_delivery_source');
        }

        return "shield-delivery-v1\n".$installation."\n".$provider."\n";
    }

    /**
     * Accept only bounded, printable provider references. Distinct prefixes separate message
     * and event identifiers even when the service uses the same external value.
     */
    private static function digest(
        #[SensitiveParameter]
        string $secret,
        string $prefix,
        #[SensitiveParameter]
        string $value,
    ): string {
        if (!preg_match('/^[!-~]{1,256}$/D', $value)) {
            throw new UnexpectedValueException('invalid_delivery_reference');
        }

        return hash_hmac('sha256', $prefix.$value, $secret);
    }
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Core\Protocol\CommandSchema;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Modules\Mail\MailAddress;
use IEXExchanger\Shield\ShieldException;
use InvalidArgumentException;
use SensitiveParameter;

/**
 * Build a single assessment from the supplied signals. A generated session
 * identifies one attempt only and never claims to recognize the visitor.
 *
 * @internal
 */
final class Screening
{
    /**
     * Keep email and network signals separate from connection settings and reject attempts
     * to override them through the context. Supply defaults for omitted fields, then
     * validate the resulting action and copy the completed request for later retries.
     *
     * @param array<string, mixed>|string|null $email Mailbox or local email features.
     * @param array<string, mixed>|string|null $ip Visitor address or local network features.
     * @param array<string, mixed> $context Additional fields from a trusted server.
     *
     * @return array{attempt_id: string, ...<string, mixed>}
     *
     * @throws ShieldException If the input lacks a signal or contains conflicting fields.
     */
    public static function prepare(
        #[SensitiveParameter]
        string|array|null $email,
        #[SensitiveParameter]
        string|array|null $ip,
        #[SensitiveParameter]
        array $context,
        string $language,
    ): array {
        if (($email === null && $ip === null)
            || array_intersect(['email', 'network', 'domain', 'policy_version', 'language'], array_keys($context))
        ) {
            throw new ShieldException('invalid_payload', language: $language);
        }

        if ($email !== null) {
            $context['email'] = self::emailSignals($email, $language);
        }

        if ($ip !== null) {
            $context['network'] = self::networkSignals($ip, $language);
        }

        $attempt = $context['attempt_id'] ?? bin2hex(random_bytes(16));
        $input = $context + [
            'attempt_id' => $attempt,
            'flow_id' => $attempt,
            'action' => 'auth.register',
            'channel' => 'api',
            'actor' => ['type' => 'guest', 'session_ref' => $attempt],
            'occurred_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ];

        if (!CommandSchema::accepts(Operation::Assess, $input)) {
            throw new ShieldException('invalid_payload', language: $language);
        }

        $snapshot = self::snapshot($input);

        if (!is_string($snapshot['attempt_id'] ?? null)) {
            throw new ShieldException('invalid_payload', language: $language);
        }

        return $snapshot;
    }

    /**
     * PHP copies arrays by value but preserves explicit references inside
     * them. Rebuild the validated, bounded tree so reusing a form variable
     * cannot change the saved recipient, attempt ID or other retry data.
     *
     * @template Key of array-key
     *
     * @param array<Key, mixed> $input
     *
     * @return array<Key, mixed>
     */
    private static function snapshot(#[SensitiveParameter] array $input): array
    {
        $copy = [];

        foreach ($input as $key => $value) {
            $copy[$key] = is_array($value) ? self::snapshot($value) : $value;
        }

        return $copy;
    }

    /**
     * A private assessment needs a domain and recipient reference.
     * Domain-only observation is available through the email endpoint.
     * Validate raw strings using the same parser as feature extraction.
     *
     * @param string|array<string, mixed> $email
     *
     * @return array<string, mixed>
     */
    private static function emailSignals(#[SensitiveParameter] string|array $email, string $language): array
    {
        $signals = is_string($email) ? ['address' => $email] : $email;
        if (!isset($signals['address'])) {
            if (!isset($signals['domain'], $signals['address_ref'])) {
                throw new ShieldException('invalid_payload', language: $language);
            }

            return $signals;
        }

        if (!is_string($signals['address']) || isset($signals['address_ref']) || isset($signals['domain'])) {
            throw new ShieldException('invalid_payload', language: $language);
        }

        try {
            MailAddress::parse($signals['address'], true);
        } catch (InvalidArgumentException) {
            throw new ShieldException('invalid_payload', language: $language);
        }

        return $signals;
    }

    /**
     * A network must represent one visitor. The service validates whether
     * an otherwise well-formed IP is routable for the selected environment.
     *
     * @param string|array<string, mixed> $ip
     *
     * @return array<string, mixed>
     */
    private static function networkSignals(#[SensitiveParameter] string|array $ip, string $language): array
    {
        $signals = is_string($ip) ? ['ip' => $ip] : $ip;
        if (isset($signals['ip']) === isset($signals['ip_ref'])) {
            throw new ShieldException('invalid_payload', language: $language);
        }

        return $signals;
    }
}

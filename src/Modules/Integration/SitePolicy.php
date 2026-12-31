<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Integration;

use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Shield;
use IEXExchanger\Shield\ShieldException;
use SensitiveParameter;

/**
 * Choose transport permissions from the application's verified event source. The adapter
 * must authenticate that source before assigning a label to a submitted event.
 *
 * @internal
 *
 * @phpstan-import-type EventFields from Envelope
 */
final class SitePolicy
{
    /**
     * Return a shared connection unchanged. For a map of connections, resolve the primary
     * source scope and require a Shield instance under that exact key. An invalid source or
     * missing mapping raises an error before any request is sent.
     *
     * @param EventFields $event
     * @param array<string, Shield>|Shield $clients
     */
    public static function sender(
        #[SensitiveParameter]
        array $event,
        #[SensitiveParameter]
        array|Shield $clients,
    ): Shield {
        if ($clients instanceof Shield) {
            return $clients;
        }

        $scopes = self::scopes($event);
        $client = $scopes ? ($clients[$scopes[0]] ?? null) : null;

        if (!$client instanceof Shield) {
            throw new ShieldException('invalid_event_source');
        }

        return $client;
    }

    /**
     * Match schema version 1 and the event type against the permitted producers. Return the
     * source scope first so the worker can select a connection. Append local.denied when the
     * event records a denial made by the application.
     *
     * @param EventFields $event
     *
     * @return list<string>
     */
    public static function scopes(#[SensitiveParameter] array $event): array
    {
        $source = $event['event_source'] ?? null;
        $type = $event['type'] ?? null;
        $expected = match ($type) {
            'email.delivered', 'email.bounced', 'email.complaint' => ['delivery'],
            'exchange.paid', 'exchange.completed', 'exchange.cancelled' => ['payment'],
            'account.abuse', 'account.reversed' => ['operator'],
            'account.created', 'account.activated', 'account.useful', 'privilege.granted', 'exchange.created', 'exchange.expired',
            'reserve.held', 'reserve.released', 'email.sent', 'email.verified', 'integration.window' => ['backend'],
            'decision.applied', 'local.denied' => ['backend', 'operator'],
            default => [],
        };
        if (($event['schema_version'] ?? null) !== 1 || !in_array($source, $expected, true)) {
            return [];
        }

        $scopes = ['events.'.$source];

        if ($type === 'local.denied') {
            $scopes[] = 'local.denied';
        }

        return $scopes;
    }

    /**
     * Check approval, site and nonce formats, key length and the five-minute observation
     * window. Bind the reference to the site, nonce and issuance time so separate sites can
     * process the same nonce independently. Invalid or stale input yields no signal.
     */
    public static function session(
        bool $approved,
        #[SensitiveParameter]
        string $key,
        string $site,
        #[SensitiveParameter]
        string $nonce,
        int $issuedAt,
        int $now,
    ): ?string {
        if (!$approved || strlen($key) < 32 || $issuedAt < 1 || $issuedAt > Fields::MAX_SAFE_INTEGER
            || $issuedAt > $now || $now - $issuedAt >= 300
            || !preg_match('/^[A-Za-z0-9_-]{1,80}$/D', $site)
            || !preg_match('/^[A-Za-z0-9_-]{16,128}$/D', $nonce)) {
            return null;
        }

        return hash_hmac('sha256', implode("\0", ['session-v1', $site, $nonce, (string) $issuedAt]), $key);
    }
}

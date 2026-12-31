<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Protocol;

use IEXExchanger\Shield\Core\Validation\Fields;

/**
 * Validate the allowed values of a named command field. Parent objects resolve ambiguous
 * names such as type before invoking this validator.
 *
 * @internal
 */
final class CommandFields
{
    private const array VALUES = [
        'action' => ['exchange.create', 'auth.register', 'email.send'],
        'applied_decision' => ['allow', 'block', 'verify_email', 'review', 'limit'],
        'event.type' => [
            'account.activated', 'account.useful', 'privilege.granted', 'account.abuse', 'account.reversed',
            'local.denied', 'decision.applied', 'account.created', 'exchange.created',
            'exchange.paid', 'exchange.completed', 'exchange.expired', 'exchange.cancelled',
            'reserve.held', 'reserve.released', 'email.sent', 'email.delivered',
            'email.bounced', 'email.complaint', 'email.verified', 'integration.window',
        ],
        'step' => ['initial', 'after_email', 'after_review'],
        'channel' => ['web', 'api', 'mobile', 'mini_app', 'telegram'],
        'actor.type' => ['guest', 'new', 'user', 'customer', 'partner'],
        'tor' => ['detected', 'not_detected', 'unknown'],
        'source' => ['local'],
        'category' => [
            'vpn',
            'proxy',
            'hosting',
            'shared',
            'mobile',
            'corporate',
            'residential',
            'unknown',
            'datacenter',
        ],
        'family_version' => ['family-v2'],
        'generated_name_signal' => ['high', 'low', 'unknown'],
    ];

    /**
     * Validate values as well as field names. An IP reference must be a digest even if the
     * application accidentally supplied a raw IP in the correct field.
     */
    public static function accepts(string $name, #[\SensitiveParameter] mixed $value): bool
    {
        if (isset(self::VALUES[$name])) {
            return in_array($value, self::VALUES[$name], true);
        }

        return match ($name) {
            'language' => Fields::validLanguage($value),
            'ip_ref', 'prefix_ref', 'asn_ref', 'country_ref', 'previous_ip_ref',
            'family_v2_ref', 'previous_address_ref', 'account_ref', 'evidence_ref' => Fields::validDigest($value),
            'delivery_status', 'delivery_category', 'sender_ref', 'template_ref' => is_string($value),
            'name_pattern' => is_string($value) && preg_match('/^mp2_[a-f0-9]{32}$/D', $value) === 1,
            'order_created', 'account_created', 'reserve_held', 'automated', 'verified',
            'unpaid_unavailable', 'spelling_confirmed' => is_bool($value),
            'active_unpaid_count' => Fields::validCounter($value),
            'schema_version' => $value === 1,
            'node_ref' => is_string($value) && preg_match('/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/D', $value) === 1,
            'policy_version' => Fields::inRange($value, 1, 2_147_483_647),
            'version', 'sequence' => Fields::validCounter($value, 1),
            'reserve_percent' => Fields::inRange($value, 0, 100),
            'account_age_days' => Fields::inRange($value, 0, 36500),
            'occurred_at', 'observed_at' => Fields::instant($value) !== null,
            'domain' => Fields::validDomain($value),
            'address' => is_string($value) && preg_match('/\A.{1,4096}\z/us', $value) === 1,
            'ip' => is_string($value) && filter_var($value, FILTER_VALIDATE_IP) !== false,
            default => Fields::validId($value),
        };
    }
}

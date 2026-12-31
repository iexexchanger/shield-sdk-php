<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Integration;

use InvalidArgumentException;

/**
 * Map trusted application entry points to existing Shield operations. A profile selects
 * a route without granting new permissions or exposing a client-selected action.
 *
 * @internal
 *
 * @phpstan-import-type AssessmentFields from Envelope
 * @phpstan-import-type RoutedAssessment from Envelope
 */
final class ActionProfile
{
    /**
     * Resolve a trusted profile to its action and route in that order. Several profiles share
     * an action while retaining distinct entry points for reconciliation.
     */
    public const array ROUTES = [
        'registration' => ['auth.register', 'registration'],
        'exchange_order' => ['exchange.create', 'exchange_order'],
        'password_reset' => ['email.send', 'password_reset'],
        'resend' => ['email.send', 'resend'],
        'email_verify' => ['email.send', 'email_verify'],
        'support' => ['email.send', 'support'],
        'promo_code' => ['exchange.create', 'exchange_quote'],
        'partner_registration' => ['auth.register', 'invitation'],
    ];

    /**
     * Check the common attempt fields and require an actor with a session
     * or user reference. Exchange profiles need direction and operation
     * references. Other profiles need a domain and recipient reference.
     * Report missing paths in a stable order for diagnostics.
     *
     * @param AssessmentFields $input Partial input before checking required profile fields.
     *
     * @return list<string>
     *
     * @throws InvalidArgumentException If the server selected an unknown profile.
     */
    public static function missingProfileFields(string $profile, #[\SensitiveParameter] array $input): array
    {
        [$action] = self::ROUTES[$profile] ?? throw new InvalidArgumentException('unknown_profile');
        $missing = [];

        foreach (['action', 'attempt_id', 'flow_id', 'channel', 'occurred_at'] as $field) {
            if (!isset($input[$field]) || $input[$field] === '') {
                $missing[] = $field;
            }
        }

        if (
            !isset($input['actor']['type'])
            || !isset($input['actor']['session_ref'])
            && !isset($input['actor']['user_ref'])
        ) {
            $missing[] = 'actor';
        }

        $group = $action === 'exchange.create' ? 'exchange' : 'email';
        $fields = $group === 'exchange' ? ['direction_ref', 'operation_ref'] : ['domain', 'address_ref'];

        foreach ($fields as $field) {
            if (!isset($input[$group][$field]) || $input[$group][$field] === '') {
                $missing[] = $group.'.'.$field;
            }
        }

        return $missing;
    }

    /**
     * Match the supplied action to the profile and reject conflicting routes or raw
     * addresses. Pass the selected route to the assessment builder only after the profile's
     * required fields are present.
     *
     * @param AssessmentFields $input
     *
     * @return RoutedAssessment
     *
     * @throws InvalidArgumentException If the input cannot be used for this profile.
     */
    public static function prepare(string $profile, #[\SensitiveParameter] array $input): array
    {
        [$action, $route] = self::ROUTES[$profile] ?? throw new InvalidArgumentException('unknown_profile');
        if (
            ($input['action'] ?? null) !== $action
            || self::missingProfileFields($profile, $input)
            || array_key_exists('route_code', $input)
            && $input['route_code'] !== $route
            || isset($input['email']['address'])
            || isset($input['network']['ip'])
        ) {
            throw new InvalidArgumentException('invalid_profile_context');
        }

        return Envelope::assessment($input, $route);
    }
}

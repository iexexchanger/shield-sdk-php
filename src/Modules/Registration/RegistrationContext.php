<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Registration;

use IEXExchanger\Shield\Core\Validation\Fields;

/**
 * Validate registration metadata independently of the HTTP transport. An OAuth entry may
 * arrive over the API. Only the enumerated entry points, sources and benefits belong in
 * this context.
 *
 * @internal
 */
final class RegistrationContext
{
    /**
     * Entry identifiers accepted in both signup and privilege contexts. Session creation and
     * subsequent payload validation use this same vocabulary.
     */
    public const array ENTRIES = ['web', 'app', 'oauth', 'invitation', 'partner', 'exchange'];

    /**
     * Permitted first-grant categories. The chosen benefit binds the privilege attempt to the
     * corresponding business command and original registration.
     */
    public const array BENEFITS = ['trial', 'bonus', 'invite', 'reserve', 'bulk_mail', 'upgrade'];

    /**
     * Map each supported account or privilege outcome to its expected source. Backend
     * activity and operator-confirmed abuse require different provenance in an event.
     */
    public const array SOURCES = [
        'account.activated' => 'backend',
        'account.useful' => 'backend',
        'privilege.granted' => 'backend',
        'account.abuse' => 'operator',
        'account.reversed' => 'operator',
    ];

    /**
     * Check the stage and permitted fields for an account or privilege assessment. Each
     * privilege requires a separate attempt, even when referencing a successful
     * registration.
     *
     * @param array<string, mixed> $fields Assessment fields awaiting registration validation.
     */
    public static function accepts(#[\SensitiveParameter] array $fields): bool
    {
        $context = $fields['registration'] ?? null;

        if (
            ($fields['action'] ?? null) !== 'auth.register'
            || ($fields['schema_version'] ?? null) !== 1
            || !isset($fields['route_code'], $fields['attempt_id'], $fields['flow_id'])
            || !isset($fields['actor']['type'], $fields['channel'], $fields['occurred_at'])
            || (!isset($fields['actor']['session_ref']) && !isset($fields['actor']['user_ref']))
            || !is_array($context)
            || !in_array($context['entry'] ?? null, self::ENTRIES, true)
        ) {
            return false;
        }

        foreach (['sequence_ref', 'target_ref'] as $field) {
            if (array_key_exists($field, $context)
                && (!is_string($context[$field]) || !preg_match('/^[a-f0-9]{64}$/D', $context[$field]))) {
                return false;
            }
        }

        $base = ['entry', 'stage', 'sequence_ref'];

        if (($context['stage'] ?? null) === 'signup') {
            return !array_diff(array_keys($context), $base);
        }

        /*
         * Signup can be screened before the visitor supplies an address.
         * Granting a benefit is different. The service matches the recipient
         * to the original account creation record as well as the user reference.
         */
        return ($context['stage'] ?? null) === 'privilege'
            && (isset($fields['email']['address']) || isset($fields['email']['address_ref'], $fields['email']['domain']))
            && !array_diff(array_keys($context), $base, ['benefit', 'origin_attempt_id', 'target_ref'])
            && is_string($fields['actor']['user_ref'] ?? null)
            && preg_match('/^[a-f0-9]{64}$/D', $fields['actor']['user_ref']) === 1
            && in_array($context['benefit'] ?? null, self::BENEFITS, true)
            && Fields::validId($context['origin_attempt_id'] ?? null)
            && $context['origin_attempt_id'] !== $fields['attempt_id'];
    }

    /**
     * Check the evidence and event source for a registration outcome. The backend confirms
     * activation and meaningful activity, while an operator reviews reported abuse.
     *
     * @param array<string, mixed> $event Outcome fields awaiting source and evidence validation.
     */
    public static function outcome(#[\SensitiveParameter] array $event): bool
    {
        $required = [
            'type', 'action', 'schema_version', 'sdk_version', 'route_code', 'policy_version',
            'stream_ref', 'sequence', 'event_source', 'evidence_ref', 'occurred_at',
            'event_id', 'assessment_id', 'flow_id', 'attempt_id',
        ];

        return !array_diff($required, array_keys($event))
            && !array_diff(array_keys($event), $required, ['domain', 'language'])
            && $event['action'] === 'auth.register'
            && self::SOURCES[$event['type']] === $event['event_source'];
    }
}

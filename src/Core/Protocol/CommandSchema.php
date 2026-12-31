<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Protocol;

use IEXExchanger\Shield\Modules\Integration\Envelope;
use IEXExchanger\Shield\Modules\Mail\Delivery;
use IEXExchanger\Shield\Modules\Registration\RegistrationContext;

/**
 * Reject unexpected fields before they leave the application. The API remains
 * responsible for business requirements that depend on each operation.
 */
final class CommandSchema
{
    private const array BASE = ['domain', 'policy_version', 'language'];

    private const array CONTEXT = [
        'action',
        'attempt_id',
        'flow_id',
        'occurred_at',
        'schema_version',
        'sdk_version',
        'route_code',
    ];

    private const array ASSESS = [
        'step', 'channel', 'previous_assessment_id', 'approval_id',
        'actor', 'network', 'email', 'exchange', 'behavior', 'transition_ref', 'registration',
    ];

    private const array EVENT = [
        'event_source', 'stream_ref', 'sequence', 'evidence_ref', 'window', 'account_ref',
        'event_id', 'assessment_id', 'applied_decision', 'message_ref',
        'order_created', 'account_created', 'reserve_held', 'type',
        'delivery_status', 'delivery_category', 'sender_ref', 'template_ref',
    ];

    /**
     * Validate nested shapes before JSON encoding. A submitted object must never run
     * custom serialization code where the protocol expects a scalar.
     *
     * @param array<string, mixed> $fields
     */
    public static function accepts(Operation $operation, #[\SensitiveParameter] array $fields): bool
    {
        $allowed = match ($operation) {
            Operation::MailPolicy => ['node_ref'],
            Operation::AcknowledgeMailPolicy => ['node_ref', 'version'],
            Operation::Event => [...self::CONTEXT, ...self::EVENT],
            Operation::Assess => [...self::CONTEXT, ...self::ASSESS],
            Operation::EmailCheck => ['email'],
            Operation::IPCheck => ['network'],
            default => null,
        };
        if ($allowed === null || array_diff(array_keys($fields), self::BASE, $allowed)) {
            return false;
        }

        if (
            in_array($operation, [Operation::MailPolicy, Operation::AcknowledgeMailPolicy], true)
            && (!isset($fields['node_ref']) || isset($fields['policy_version'])
                || ($operation === Operation::AcknowledgeMailPolicy && !isset($fields['version'])))
        ) {
            return false;
        }

        if (!Envelope::validRoute($fields)) {
            return false;
        }
        if (
            $operation === Operation::Event
            && (!Delivery::accepts($fields) || !Envelope::validEvent($fields))
        ) {
            return false;
        }

        foreach ($fields as $key => $value) {
            if ($key === 'registration') {
                /*
                 * Validate registration after its sibling groups. Their order in a
                 * caller's array must never decide whether an invalid actor is indexed.
                 */
                continue;
            }

            if ($key === 'window') {
                /*
                 * The nested reconciliation window has its own counters and invariants. Once
                 * validated, it must not be checked again as an ordinary scalar.
                 */
                continue;
            }

            if (!CommandSignals::accepts($key, $value)) {
                return false;
            }
        }

        return match ($operation) {
            Operation::Assess => self::validAssessment($fields),
            Operation::EmailCheck => self::validInspection($fields['email'] ?? []),
            Operation::IPCheck => array_keys($fields['network'] ?? []) === ['ip'],
            default => true,
        };
    }

    /**
     * A standalone inspection accepts a domain without a recipient reference.
     * Ownership and rotation belong to assessments, even if the caller passes
     * an explicit false verification flag. Raw mail cannot carry derived data.
     *
     * @param array<string, mixed> $email
     */
    private static function validInspection(#[\SensitiveParameter] array $email): bool
    {
        return !isset($email['verified']) && !isset($email['previous_address_ref'])
            && (isset($email['address']) || isset($email['domain']));
    }

    /**
     * Validate the subject once the action is known. Offline field checks may
     * validate a single group before a handler chooses the action. A restored
     * assessment, however, must satisfy the same rules as a fresh screen.
     *
     * A zero unpaid count is a measurement. Its absence is meaningful too,
     * so a counter-only assessment must explicitly report an unavailable count
     * when it has no measurement. Quote identifiers alone identify no visitor.
     *
     * @param array<string, mixed> $fields
     */
    private static function validAssessment(#[\SensitiveParameter] array $fields): bool
    {
        if (!self::validStep($fields)
            || (array_key_exists('registration', $fields) && !RegistrationContext::accepts($fields))
        ) {
            return false;
        }

        $action = $fields['action'] ?? null;
        if ($action === null) {
            return true;
        }

        $actor = $fields['actor'] ?? null;
        if ($actor !== null && (!isset($actor['type']) || (!isset($actor['session_ref']) && !isset($actor['user_ref'])))) {
            return false;
        }

        $email = $fields['email'] ?? [];
        $hasEmail = isset($email['address']) || isset($email['domain'], $email['address_ref']);
        if (isset($fields['email']) && !$hasEmail) {
            return false;
        }

        $hasVisitor = $hasEmail || isset($fields['network']['ip']) || isset($fields['network']['ip_ref']);
        $exchange = $fields['exchange'] ?? [];

        if ($action === 'exchange.create') {
            return $hasVisitor || isset($exchange['active_unpaid_count']) || ($exchange['unpaid_unavailable'] ?? false);
        }

        return !isset($fields['exchange']) && ($action === 'email.send' ? $hasEmail : $hasVisitor);
    }

    /**
     * A transition ticket starts a flow exactly once. A continuation must
     * identify its preceding decision and supply the evidence for its step.
     * An approval can only accompany operator review.
     *
     * @param array<string, mixed> $fields
     */
    private static function validStep(#[\SensitiveParameter] array $fields): bool
    {
        $step = $fields['step'] ?? 'initial';
        if ($step === 'initial') {
            return !isset($fields['previous_assessment_id']) && !isset($fields['approval_id']);
        }

        if (isset($fields['transition_ref']) || !isset($fields['previous_assessment_id'])) {
            return false;
        }

        return $step === 'after_review'
            ? isset($fields['approval_id'])
            : !isset($fields['approval_id']) && ($fields['email']['verified'] ?? false) === true;
    }
}

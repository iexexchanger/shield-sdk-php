<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Integration;

use IEXExchanger\Shield\Core\Protocol\CommandSchema;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Modules\Registration\RegistrationContext;
use InvalidArgumentException;

/**
 * Attach SDK context to requests and validate relationships that span several fields.
 * Assessment and event routes share the same action table. Outcomes also carry the
 * producer's source and position in its delivery stream.
 *
 * @internal
 *
 * @phpstan-type AssessmentFields array{
 *     action?: string, attempt_id?: string, flow_id?: string, occurred_at?: string, channel?: string,
 *     actor?: array<string, string|int|bool>, email?: array<string, string|bool>,
 *     network?: array<string, string>, exchange?: array<string, string|int|bool|array<string, int|bool>>,
 *     ...<string, int|string|array<string, string|int>>
 * }
 * @phpstan-type RoutedAssessment array{
 *     action: string, attempt_id?: string, flow_id?: string, occurred_at?: string,
 *     channel?: string, step?: string, previous_assessment_id?: string, approval_id?: string,
 *     domain?: string, language?: string, policy_version?: int, schema_version: 1,
 *     sdk_version: string, route_code: string, transition_ref?: string,
 *     actor?: array<string, string|int|bool>, network?: array<string, string>,
 *     email?: array<string, string|bool>, behavior?: array<string, int>,
 *     exchange?: array<string, string|int|bool|array<string, int|bool>>,
 *     registration?: array<string, string>
 * }
 * @phpstan-type EventFields array{
 *     type?: string, action?: string, event_id?: string, attempt_id?: string,
 *     assessment_id?: string, flow_id?: string, occurred_at?: string,
 *     domain?: string, language?: string, policy_version?: int, schema_version?: int,
 *     sdk_version?: string, route_code?: string, event_source?: string,
 *     stream_ref?: string, sequence?: int, evidence_ref?: string,
 *     window?: array{
 *         starts_at: string, channel: string, attempts: int, submitted: int,
 *         technical_errors: int, retries: int, applied: int, completed: int
 *     },
 *     account_ref?: string, applied_decision?: string, message_ref?: string,
 *     order_created?: bool, account_created?: bool, reserve_held?: bool,
 *     delivery_status?: string, delivery_category?: string, sender_ref?: string, template_ref?: string
 * }
 */
final class Envelope
{
    /**
     * Identify the SDK release in assessments and delivery diagnostics. Keep this
     * identifier separate from the API contract version and the host application's
     * version so the same attempt can be reconciled across deployments.
     */
    public const string SDK_VERSION = 'php_1_0_0';

    /**
     * Routes permitted for each assessment action. The same table checks the route attached
     * to an outcome so it can be reconciled with the original request.
     */
    private const array ROUTES = [
        'auth.register' => ['registration', 'invitation'],
        'exchange.create' => ['exchange_order', 'exchange_quote'],
        'email.send' => [
            'email_verify', 'email_change', 'password_reset', 'resend', 'support',
            'payment_notice', 'security_notice',
        ],
    ];

    /**
     * Integer counters required in a completed hourly window. Retries are counted separately
     * because multiple transmissions may belong to one submitted attempt.
     */
    private const array MEASURES = [
        'attempts',
        'submitted',
        'technical_errors',
        'retries',
        'applied',
        'completed',
    ];

    /**
     * Stamp the assessment with schema version 1, this SDK release and the selected route.
     * Revalidate the assembled document because the route restricts which action and
     * registration context can accompany the supplied signals.
     *
     * @param AssessmentFields $assessment
     *
     * @return RoutedAssessment
     *
     * @throws InvalidArgumentException If the action and route do not match.
     */
    public static function assessment(#[\SensitiveParameter] array $assessment, string $route): array
    {
        $result = [
            ...$assessment,
            'schema_version' => 1,
            'sdk_version' => self::SDK_VERSION,
            'route_code' => $route,
        ];
        if (!isset($result['action']) || !CommandSchema::accepts(Operation::Assess, $result)) {
            throw new InvalidArgumentException('invalid_assessment_context');
        }

        return $result;
    }

    /**
     * Attach the stream position, source, route and optional evidence reference to the
     * producer's fields. Check the complete event after assembly so that a delivery,
     * registration outcome or hourly summary is validated against its own rules.
     *
     * @param array<string, mixed> $event Unvalidated event including database-supplied window counts.
     *
     * @return EventFields
     *
     * @throws InvalidArgumentException If the resulting event context is inconsistent.
     */
    public static function event(
        #[\SensitiveParameter]
        array $event,
        string $route,
        string $stream,
        int $sequence,
        string $source = 'backend',
        ?string $evidence = null,
    ): array {
        $result = [
            ...$event,
            'schema_version' => 1,
            'sdk_version' => self::SDK_VERSION,
            'route_code' => $route,
            'stream_ref' => $stream,
            'sequence' => $sequence,
            'event_source' => $source,
        ];
        if ($evidence !== null) {
            $result['evidence_ref'] = $evidence;
        }

        if (!CommandSchema::accepts(Operation::Event, $result)) {
            throw new InvalidArgumentException('invalid_event_context');
        }

        return $result;
    }

    /**
     * Check an optional route against the action shared by requests and responses. Validate
     * the action type before using it to index the route table.
     *
     * @param array<string, mixed> $fields Unvalidated fields shared by multiple operations.
     */
    public static function validRoute(#[\SensitiveParameter] array $fields): bool
    {
        if (array_key_exists('schema_version', $fields) && $fields['schema_version'] !== 1) {
            return false;
        }

        if (!array_key_exists('route_code', $fields)) {
            return true;
        }

        $action = $fields['action'] ?? null;

        return is_string($action) && in_array($fields['route_code'], self::ROUTES[$action] ?? [], true);
    }

    /**
     * Check the event envelope and source against the event type. A source label describes
     * provenance and grants no permission to submit training outcomes.
     *
     * @param array<string, mixed> $fields Event values before checking the nested window and source.
     */
    public static function validEvent(#[\SensitiveParameter] array $fields): bool
    {
        $type = $fields['type'] ?? null;
        $paired = array_key_exists('stream_ref', $fields);

        if (
            $paired !== array_key_exists('sequence', $fields)
            || ($type === 'integration.window') !== array_key_exists('window', $fields)
        ) {
            return false;
        }

        if (
            array_intersect(['stream_ref', 'evidence_ref', 'event_source', 'window'], array_keys($fields))
            && ($fields['schema_version'] ?? null) !== 1
        ) {
            return false;
        }

        if (
            array_key_exists('account_ref', $fields)
            && ($type !== 'account.created'
                || ($fields['action'] ?? null) !== 'auth.register' || ($fields['schema_version'] ?? null) !== 1)
        ) {
            return false;
        }
        /*
         * Account creation is a distinct outcome. Mixing it with decision or delivery data would
         * prevent the server from acknowledging the event.
         */
        if ($type === 'account.created') {
            $unrelated = [
                'message_ref',
                'applied_decision',
                'account_created',
                'order_created',
                'reserve_held',
            ];
            if (
                ($fields['action'] ?? null) !== 'auth.register'
                || array_intersect($unrelated, array_keys($fields))
            ) {
                return false;
            }
        }

        if (is_string($type) && isset(RegistrationContext::SOURCES[$type])) {
            return RegistrationContext::outcome($fields);
        }

        if ($type === 'integration.window') {
            return self::validWindow($fields);
        }

        return match ($fields['event_source'] ?? 'backend') {
            'backend' => true,
            'delivery' => in_array($type, ['email.delivered', 'email.bounced', 'email.complaint'], true),
            'payment' => in_array($type, ['exchange.paid', 'exchange.completed', 'exchange.cancelled'], true),
            'operator' => in_array($type, ['local.denied', 'decision.applied'], true),
            default => false,
        };
    }

    /**
     * Validate a completed UTC hour with integer measurements. Inspect fractional seconds
     * before parsing timestamps to avoid rounding a boundary into another hour.
     *
     * @param array<string, mixed> $fields Unvalidated event including its hourly measurements.
     */
    private static function validWindow(#[\SensitiveParameter] array $fields): bool
    {
        $window = $fields['window'] ?? null;
        $allowed = [
            'type', 'schema_version', 'sdk_version', 'event_source', 'event_id', 'domain',
            'action', 'policy_version', 'occurred_at', 'route_code', 'stream_ref', 'sequence', 'window', 'language',
        ];
        if (
            !is_array($window)
            || array_diff(array_keys($fields), $allowed)
            || !isset($fields['event_id'], $fields['policy_version'], $fields['stream_ref'], $fields['route_code'], $fields['sdk_version'])
            || ($fields['event_source'] ?? null) !== 'backend'
            || array_diff(array_keys($window), self::MEASURES, ['starts_at', 'channel'])
            || !in_array($window['channel'] ?? null, ['web', 'mobile', 'mini_app', 'telegram', 'api'], true)
        ) {
            return false;
        }

        $start = Fields::instant($window['starts_at'] ?? null);
        $end = Fields::instant($fields['occurred_at'] ?? null);

        if (
            !$start
            || !$end
            || $start->getTimestamp() % 3600 !== 0
            || preg_match('/\.\d*[1-9]/', $window['starts_at'])
            || $end < $start->modify('+1 hour')
            || $end > $start->modify('+31 days')
        ) {
            return false;
        }

        foreach (self::MEASURES as $key) {
            $value = $window[$key] ?? null;

            if (!is_int($value) || $value < 0 || $value > 10_000_000) {
                return false;
            }
        }

        return $window['submitted'] <= $window['attempts']
            && max($window['technical_errors'], $window['applied'], $window['completed']) <= $window['submitted'];
    }
}

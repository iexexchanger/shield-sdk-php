<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Core\Validation\Fields;

/**
 * Match the proposed and applied protection to the current action. The server may report
 * a recommendation without enforcing it in this request.
 *
 * @internal
 */
final class ProtectionEffect
{
    private const array RESOURCES = [
        'auth.register' => ['registration'],
        'exchange.create' => ['order', 'reserve'],
        'email.send' => ['mail'],
    ];

    private const array REASONS = [
        'CORRELATED_ABUSE',
        'AUTOMATED_SERIES',
        'FORM_MIGRATION',
        'NETWORK_MIGRATION',
        'MAIL_GENERATOR',
        'RESERVE_ABUSE',
        'COORDINATED_SERIES',
        'MAIL_DOMAIN_WAVE',
    ];

    private const array STATUSES = [
        'observed',
        'applied',
        'covered',
        'budget',
        'queue',
        'stale',
        'quality',
        'partial',
    ];

    private const array LEVELS = [
        'observe',
        'gentle',
        'standard',
        'strict',
        'adaptive',
        'attack',
        'custom',
    ];

    /**
     * Check the intent digest and allow a failure policy only in enforcement mode. When a
     * protection record is present, verify that its resource, proposal and application
     * status are consistent with the action and the current step.
     *
     * @param array<string, mixed> $report
     */
    public static function accepts(array $report): bool
    {
        if (array_key_exists('failure_policy', $report)) {
            $enforced = ($report['mode'] ?? null) === 'enforce';

            if (!$enforced || !in_array($report['failure_policy'], ['defer', 'deny'], true)) {
                return false;
            }
        }

        if (!Fields::optional($report, ['intent_group'], Fields::validDigest(...))) {
            return false;
        }

        if (!array_key_exists('protection', $report)) {
            return true;
        }

        $effect = $report['protection'];
        $action = $report['action'] ?? null;

        return is_string($action)
            && self::validEffect($effect, $action)
            && self::matchesStep($report, $effect)
            && self::matchesDecision($report, $effect);
    }

    /**
     * Each action protects a different resource. An email operation cannot
     * itself request email verification, which would cause a delivery loop.
     */
    private static function validEffect(mixed $effect, string $action): bool
    {
        if (!is_array($effect) || count($effect) !== 7) {
            return false;
        }

        $resources = self::RESOURCES[$action] ?? [];
        $actions = $action === 'email.send' ? ['review', 'limit'] : ['verify_email', 'review', 'limit'];

        return in_array($effect['resource'] ?? null, $resources, true)
            && in_array($effect['status'] ?? null, self::STATUSES, true)
            && in_array($effect['level'] ?? null, self::LEVELS, true)
            && in_array($effect['reason'] ?? null, self::REASONS, true)
            && in_array($effect['proposed'] ?? null, $actions, true)
            && Fields::inRange($effect['ttl_seconds'] ?? null, 1, 3600)
            && Fields::inRange($effect['signal_groups'] ?? null, 2, 7);
    }

    /**
     * A mail wave must agree with the proposed action for this registration.
     * After email confirmation, only a confirmed wave or corroborated series
     * can still justify review or a temporary limit.
     *
     * @param array<string, mixed> $report
     * @param array<string, mixed> $effect
     */
    private static function matchesStep(array $report, array $effect): bool
    {
        $wave = $effect['reason'] === 'MAIL_DOMAIN_WAVE';
        $registration = $report['action'] === 'auth.register';
        $waveStatus = $report['mail_wave']['status'] ?? null;

        if ($wave) {
            $linked = in_array($waveStatus, ['linked', 'confirmed'], true);
            $proposal = $report['mail_wave']['proposed'] ?? null;

            if (!$registration || !$linked || $effect['proposed'] !== $proposal) {
                return false;
            }
        }

        $step = $report['step'] ?? null;

        if ($step === 'initial') {
            return true;
        }

        if ($step !== 'after_email' || !$registration || $effect['proposed'] === 'verify_email') {
            return false;
        }

        if ($wave) {
            return $waveStatus === 'confirmed';
        }

        return $effect['reason'] === 'COORDINATED_SERIES'
            && is_array($report['campaign_reasons'] ?? null)
            && in_array('REGISTRATION_CORROBORATED', $report['campaign_reasons'], true);
    }

    /**
     * Treat a proposal as informational until the service marks it applied. An applied
     * effect requires enforcement mode, an active protection level and a proposed action
     * equal to the final decision.
     *
     * @param array<string, mixed> $report
     * @param array<string, mixed> $effect
     */
    private static function matchesDecision(array $report, array $effect): bool
    {
        if ($effect['status'] !== 'applied') {
            return true;
        }

        return ($report['mode'] ?? null) === 'enforce'
            && $effect['level'] !== 'observe'
            && $effect['proposed'] === ($report['decision'] ?? null);
    }
}

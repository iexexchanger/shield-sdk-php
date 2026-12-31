<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use DateTimeImmutable;
use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Modules\Checks\Result\AssessmentContext;
use IEXExchanger\Shield\Modules\Checks\Result\EnforcementMode;
use IEXExchanger\Shield\Modules\Checks\Result\Explanation;
use IEXExchanger\Shield\Modules\Checks\Result\RiskProfile;
use IEXExchanger\Shield\Modules\Checks\Result\Verdict;
use IEXExchanger\Shield\Modules\Integration\Envelope;
use IEXExchanger\Shield\ShieldException;
use SensitiveParameter;

/**
 * Convert a server response into an assessment only after verifying its relationship to the
 * submitted step. Matching the attempt, validating the supporting evidence and checking the
 * deadline are all required before exposing the decision.
 *
 * @internal
 */
final class AssessmentParser
{
    /**
     * Match the attempt ID, action, flow and channel before interpreting the decision.
     * Report a mismatched request separately from a malformed response so the application
     * can investigate a misplaced receipt without applying it to another attempt.
     *
     * @param array<string, mixed> $input
     * @param array<string, mixed> $body
     *
     * @throws ShieldException If the response is malformed, expired or belongs to another attempt.
     */
    public static function parse(
        #[SensitiveParameter]
        array $input,
        #[SensitiveParameter]
        array $body,
        string $mode,
        string $language,
    ): Assessment {
        foreach (['attempt_id', 'action', 'flow_id', 'channel'] as $field) {
            if (!isset($input[$field]) || ($body[$field] ?? null) !== $input[$field]) {
                throw new ShieldException('context_mismatch', language: $language);
            }
        }

        $value = $body['decision'] ?? null;
        $decision = is_string($value) ? Decision::tryFrom($value) : null;

        if (
            $decision === null
            || !self::matches($input, $body, $mode)
            || !self::validDecision($decision, $body)
            || !self::validEvidence($body)
        ) {
            throw new ShieldException('invalid_response', language: $language);
        }

        return new Assessment(
            id: $body['assessment_id'],
            context: self::context($body),
            verdict: self::verdict($body, $decision, $language),
            risk: self::risk($body),
            explanation: new Explanation(
                language: $body['language'],
                message: $body['message'],
                reasonCodes: $body['reason_codes'],
                reasonMessages: $body['reason_messages'] ?? null,
            ),
            evidence: EvidenceDecoder::assessment($body),
        );
    }

    /**
     * Preserve the exact producer and route revision confirmed on the wire.
     * A later event can reuse this context even after the project's active
     * policy changes or the worker upgrades its SDK.
     *
     * @param array<string, mixed> $body Matched receipt for the submitted step.
     */
    private static function context(array $body): AssessmentContext
    {
        return new AssessmentContext(
            attemptId: $body['attempt_id'],
            flowId: $body['flow_id'],
            action: $body['action'],
            channel: $body['channel'],
            step: $body['step'],
            policyVersion: $body['policy_version'],
            sdkVersion: $body['sdk_version'],
            routeCode: $body['route_code'] ?? null,
            schemaVersion: $body['schema_version'] ?? null,
            intentGroup: $body['intent_group'] ?? null,
        );
    }

    /**
     * Read the score and its contributing dimensions as one measurement.
     * RiskBands has already reconciled the total, including the explicit
     * null score, band and breakdown for an unassessed attempt.
     *
     * @param array<string, mixed> $body Verified score and coverage fields.
     */
    private static function risk(array $body): RiskProfile
    {
        return new RiskProfile(
            status: $body['assessment_status'],
            confidence: $body['confidence'],
            scaleVersion: $body['scale_version'],
            score: $body['risk_score'],
            band: $body['risk_band'],
            breakdown: RiskBands::breakdown($body['risk']),
            categories: $body['categories'],
            primaryCategory: $body['primary_category'] ?? null,
        );
    }

    /**
     * Check the expected mode and the route, schema, SDK and step recorded on the original
     * request. Apply the SDK version and initial step defaults only when omitted by the
     * producer, then validate the returned identifiers and permitted action values.
     *
     * @param array<string, mixed> $input
     * @param array<string, mixed> $body
     */
    private static function matches(array $input, array $body, string $mode): bool
    {
        return ($body['mode'] ?? null) === $mode
            && ($body['route_code'] ?? null) === ($input['route_code'] ?? null)
            && ($body['schema_version'] ?? null) === ($input['schema_version'] ?? null)
            && ($body['sdk_version'] ?? null) === ($input['sdk_version'] ?? Envelope::SDK_VERSION)
            && ($body['step'] ?? null) === ($input['step'] ?? 'initial')
            && Fields::validId($body['assessment_id'] ?? null)
            && Fields::validId($body['attempt_id']) && Fields::validId($body['flow_id'])
            && in_array($body['action'], ['exchange.create', 'auth.register', 'email.send'], true)
            && in_array($body['channel'], ['web', 'api', 'mobile', 'mini_app', 'telegram'], true)
            && in_array($body['step'], ['initial', 'after_email', 'after_review'], true);
    }

    /**
     * Require a positive delay in seconds for a limit and reject a retry delay on every
     * other outcome. Refuse an email verification decision on a send request because
     * satisfying it would require another send.
     *
     * @param array<string, mixed> $body
     */
    private static function validDecision(Decision $decision, array $body): bool
    {
        if ($body['action'] === 'email.send' && $decision === Decision::Verify) {
            return false;
        }

        if ($decision !== Decision::Limit) {
            return !array_key_exists('retry_after_seconds', $body);
        }

        $seconds = $body['retry_after_seconds'] ?? null;

        return Fields::validCounter($seconds, 1);
    }

    /**
     * Require the assessment state, explicit score field, check list, confidence, time
     * fields and reason codes before inspecting individual evidence sections. An unassessed
     * result still needs an explicit null score.
     *
     * @param array<string, mixed> $body
     */
    private static function validEvidence(array $body): bool
    {
        $reasons = $body['reason_codes'] ?? null;

        return isset($body['assessment_status'])
            && array_key_exists('risk_score', $body)
            && is_array($body['checks'] ?? null)
            && is_string($body['expires_at'] ?? null) && is_string($body['evaluated_at'] ?? null)
            && CheckResultValidator::validConfidence($body['confidence'] ?? null)
            && Fields::validList($reasons, Fields::validText(...))
            && EvidenceValidator::accepts($body);
    }

    /**
     * Allow the server clock to lead by up to one minute and limit the decision lifetime to
     * one day from evaluation. Treat a deadline at or before evaluation or receipt as
     * expired, including in shadow mode.
     *
     * @param array<string, mixed> $body
     *
     * @throws ShieldException For an invalid interval or a decision that already expired.
     */
    private static function verdict(array $body, Decision $decision, string $language): Verdict
    {
        $evaluated = Fields::instant($body['evaluated_at']);
        $expires = Fields::instant($body['expires_at']);

        if (!$evaluated || !$expires) {
            throw new ShieldException('invalid_expiration', language: $language);
        }

        $now = new DateTimeImmutable();

        if (
            $evaluated > $now->modify('+60 seconds')
            || $expires > $evaluated->modify('+86400 seconds')
        ) {
            throw new ShieldException('invalid_expiration', language: $language);
        }

        if ($expires <= $evaluated || $expires <= $now) {
            throw new ShieldException('expired', language: $language);
        }

        return new Verdict(
            decision: $decision,
            mode: EnforcementMode::from($body['mode']),
            evaluatedAt: $evaluated,
            expiresAt: $expires,
            retryAfterSeconds: $body['retry_after_seconds'] ?? null,
            failurePolicy: $body['failure_policy'] ?? null,
        );
    }
}

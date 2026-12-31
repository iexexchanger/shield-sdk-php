<?php

declare(strict_types=1);

use IEXExchanger\Shield\Modules\Integration\Envelope;

/**
 * Build a complete receipt for tests that exercise the application boundary.
 * A fresh clock keeps expiration tests independent of the machine's time zone.
 * No fixture opens a project connection or depends on a customer account.
 */
final class AssessmentResponse
{
    /**
     * Copy the supplied attempt identity into the response. Override individual
     * fields in the test that cares about them to keep the baseline consistent
     * across HTTP, reservation and malformed-response checks.
     *
     * @param array<string, mixed> $context Exact action, channel, flow and attempt.
     *
     * @return array<string, mixed> Valid allow response for the current SDK.
     */
    public static function forAttempt(array $context): array
    {
        $check = [
            'id' => 'test',
            'status' => 'passed',
            'reason' => 'ok',
            'effect' => 'none',
            'message' => 'Done',
        ];

        return $context + [
            'policy_version' => 1,
            'assessment_id' => 'test',
            'step' => 'initial',
            'mode' => 'enforce',
            'language' => 'en',
            'message' => 'Done',
            'sdk_version' => Envelope::SDK_VERSION,
            'categories' => [],
            'assessment_status' => 'complete',
            'scale_version' => 'bands-1',
            'risk_band' => 'R0',
            'risk_score' => 0,
            'risk' => ['email' => 0, 'network' => 0, 'behavior' => 0, 'history' => 0],
            'confidence' => 'high',
            'reason_codes' => [],
            'decision' => 'allow',
            'evaluated_at' => gmdate('c'),
            'expires_at' => gmdate('c', time() + 300),
            'checks' => [$check],
            'message_extra' => 'Текст "decision": "block" и {}',
        ];
    }
}

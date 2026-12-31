<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Modules\Checks\Result\AssessmentEvidence;
use IEXExchanger\Shield\Modules\Checks\Result\CheckResult;
use IEXExchanger\Shield\Modules\Checks\Result\Inspection;
use IEXExchanger\Shield\ShieldException;
use SensitiveParameter;

/**
 * Convert checked response fields into the observations exposed by the SDK.
 * Both lookup methods and the full assessment use the same mapping for
 * individual checks, including the source revision and optional counters.
 *
 * @internal
 */
final class EvidenceDecoder
{
    /**
     * A lookup identifies a signal and the instant when it was observed.
     * The operation does not issue a verdict, even when every check passed.
     *
     * @param array<string, mixed> $body Receipt validated by the command protocol.
     *
     * @throws ShieldException If the timestamp cannot be represented as an instant.
     */
    public static function inspection(#[SensitiveParameter] array $body): Inspection
    {
        $checkedAt = Fields::instant($body['checked_at']);
        if ($checkedAt === null) {
            throw new ShieldException('invalid_response', language: $body['language']);
        }

        return new Inspection(
            id: $body['check_id'],
            policyVersion: $body['policy_version'],
            checkedAt: $checkedAt,
            language: $body['language'],
            message: $body['message'],
            checks: self::checks($body['checks']),
            mailEvidence: $body['mail_evidence'] ?? null,
            mailAliases: $body['mail_aliases'] ?? null,
            mailWave: $body['mail_wave'] ?? null,
        );
    }

    /**
     * Attach observations only after the decision has been bound to this
     * request. Optional fields describe independent signals, so missing model
     * evidence must not suppress a network observation or campaign label.
     *
     * @param array<string, mixed> $body Validated assessment for the submitted step.
     */
    public static function assessment(#[SensitiveParameter] array $body): AssessmentEvidence
    {
        return new AssessmentEvidence(
            checks: self::checks($body['checks']),
            mail: $body['mail_evidence'] ?? null,
            network: $body['network_evidence'] ?? null,
            aliases: $body['mail_aliases'] ?? null,
            wave: $body['mail_wave'] ?? null,
            infrastructure: $body['infrastructure'] ?? null,
            trace: $body['rule_trace'] ?? null,
            protection: $body['protection'] ?? null,
            model: $body['model'] ?? null,
            modelAbstention: $body['model_abstention'] ?? null,
            missingSignals: $body['missing_signals'] ?? null,
            torConflict: $body['tor_conflict'] ?? null,
            campaignId: $body['campaign_id'] ?? null,
            campaignReasons: $body['campaign_reasons'] ?? null,
            campaignMessages: $body['campaign_messages'] ?? null,
            campaignTruncated: $body['campaign_truncated'] ?? null,
        );
    }

    /**
     * Preserve service order, skipped checks and measured zeros. Each row
     * has already passed CheckResultValidator before entering this decoder.
     *
     * @param list<array<string, mixed>> $rows
     *
     * @return list<CheckResult>
     */
    private static function checks(#[SensitiveParameter] array $rows): array
    {
        $results = [];

        foreach ($rows as $row) {
            $results[] = new CheckResult(
                id: $row['id'],
                status: $row['status'],
                reason: $row['reason'],
                effect: $row['effect'],
                message: $row['message'],
                confidence: $row['confidence'] ?? null,
                source: $row['source'] ?? null,
                sourceVersion: $row['source_version'] ?? null,
                sourceUpdatedAt: Fields::instant($row['source_updated_at'] ?? null),
                suggestedDomain: $row['suggested_domain'] ?? null,
                threshold: $row['threshold'] ?? null,
                observed: $row['observed'] ?? null,
                points: $row['points'] ?? null,
                windowSeconds: $row['window_seconds'] ?? null,
                pauseSeconds: $row['pause_seconds'] ?? null,
            );
        }

        return $results;
    }
}

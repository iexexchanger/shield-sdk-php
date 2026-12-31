<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Modules\Integration\Envelope;

/**
 * Validate the available sections of a check or assessment receipt. Individual signal
 * lookups can omit a risk record, while the assessment parser requires the complete attempt
 * context and scoring fields before invoking these shared checks.
 *
 * @internal
 */
final class EvidenceValidator
{
    private const array TEXT_LISTS = [
        'campaign_reasons',
        'campaign_messages',
        'reason_messages',
        'missing_signals',
    ];

    /**
     * Preserve the distinction between an omitted observation and an invalid
     * one. Any malformed section invalidates the entire decision, even when
     * its score and the reported action both look plausible.
     *
     * @param array<string, mixed> $report
     */
    public static function accepts(array $report): bool
    {
        return Envelope::validRoute($report)
            && self::validRisk($report)
            && self::validContext($report)
            && NetworkEvidence::accepts($report)
            && MailEvidence::accepts($report)
            && RuleTrace::accepts($report)
            && ProtectionEffect::accepts($report)
            && ModelEvidence::accepts($report);
    }

    /**
     * Check campaign and SDK identifiers, boolean flags and the lists of explanations or
     * missing signals. Optional fields can be absent, but a single message cannot replace a
     * list even when it contains only one explanation.
     *
     * @param array<string, mixed> $report
     */
    private static function validContext(array $report): bool
    {
        return Fields::optional($report, ['campaign_id', 'sdk_version'], Fields::validId(...))
            && Fields::optional($report, ['campaign_truncated', 'tor_conflict'], is_bool(...))
            && Fields::optional($report, self::TEXT_LISTS, self::textList(...));
    }

    /**
     * Validate each message independently. A single malformed translation
     * must never be dropped from a decision presented for manual review.
     */
    private static function textList(mixed $messages): bool
    {
        return Fields::validList($messages, Fields::validText(...));
    }

    /**
     * A supplied score field selects validation of the whole risk record, including an
     * explicit null score for an unassessed attempt. If the field is absent, reject any
     * remaining band, breakdown or legacy level that could be mistaken for a score.
     *
     * @param array<string, mixed> $report
     */
    private static function validRisk(array $report): bool
    {
        if (array_key_exists('risk_score', $report)) {
            return RiskBands::valid($report);
        }

        return !array_key_exists('risk', $report)
            && !array_key_exists('risk_band', $report)
            && !array_key_exists('risk_level', $report);
    }
}

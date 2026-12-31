<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Core\Validation\Fields;

/**
 * Validate the checks shared by IP, email and full assessment receipts. Status and
 * confidence values use the same definitions across these operations.
 *
 * @internal
 */
final class CheckResultValidator
{
    private const array CONFIDENCE = ['low', 'medium', 'high'];

    public const array STATUSES = [
        'passed', 'matched', 'disabled', 'missing', 'unavailable', 'excepted', 'not_applicable',
    ];

    /**
     * Require a nonempty list of individual checks and validate every entry. A missing
     * signal can have an explicit status, while an empty list gives the application no
     * record of what the service evaluated.
     */
    public static function accepts(mixed $checks): bool
    {
        return $checks !== [] && Fields::validList($checks, self::validCheck(...));
    }

    /**
     * Accept the three protocol labels low, medium and high using a strict comparison. Each
     * caller decides whether its source must supply a label or may omit the field entirely.
     */
    public static function validConfidence(mixed $value): bool
    {
        return in_array($value, self::CONFIDENCE, true);
    }

    /**
     * Require a known status and the four text fields that identify and explain the check.
     * Validate optional source information, counters and update time separately so an absent
     * measurement stays distinct from a reported zero.
     */
    private static function validCheck(mixed $check): bool
    {
        if (!is_array($check) || !in_array($check['status'] ?? null, self::STATUSES, true)) {
            return false;
        }

        foreach (['id', 'reason', 'effect', 'message'] as $name) {
            if (!Fields::validText($check[$name] ?? null)) {
                return false;
            }
        }

        $texts = ['source', 'suggested_domain', 'source_version'];
        $counters = ['threshold', 'observed', 'points', 'window_seconds', 'pause_seconds'];

        return Fields::optional($check, ['confidence'], self::validConfidence(...))
            && Fields::optional($check, $texts, Fields::validText(...))
            && Fields::optional($check, $counters, Fields::validCounter(...))
            && (!array_key_exists('source_updated_at', $check) || Fields::instant($check['source_updated_at']) !== null);
    }
}

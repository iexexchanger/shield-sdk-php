<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Mail;

/**
 * Separate personal numbers and business identifiers from opaque tokens.
 * Keeping the original separators is essential because joining two valid
 * phone numbers would otherwise look like a single high-entropy number.
 *
 * @internal
 */
final class NumberPattern
{
    /**
     * Recognize repeated eight-digit groups shaped like YYYYMMDD or DDMMYYYY. The pattern
     * only indicates structure and provides no evidence of age or calendar validity.
     */
    private static function dateBlocks(#[\SensitiveParameter] string $value): bool
    {
        if (strlen($value) % 8 !== 0) {
            return false;
        }

        foreach (str_split($value, 8) as $part) {
            if (
                !self::dateParts(substr($part, 0, 4), substr($part, 4, 2), substr($part, 6))
                && !self::dateParts(substr($part, 4), substr($part, 2, 2), substr($part, 0, 2))
            ) {
                return false;
            }
        }

        return true;
    }

    /**
     * Bound year, month and day independently for the numeric pattern check. The loose
     * bounds deliberately allow dates that a full calendar validator would reject.
     */
    private static function dateParts(
        #[\SensitiveParameter]
        string $year,
        #[\SensitiveParameter]
        string $month,
        #[\SensitiveParameter]
        string $day,
    ): bool {
        return $year >= 1900 && $year <= 2099 && $month >= 1 && $month <= 12 && $day >= 1 && $day <= 31;
    }

    /**
     * Ignore short account numbers and familiar login patterns. Exclude repeated and ordered
     * runs before treating a long numeric token as generated.
     */
    public static function token(
        #[\SensitiveParameter]
        string $base,
        #[\SensitiveParameter]
        string $value,
        int $distinct,
    ): bool {
        $length = strlen($value);

        if ($length < 20 || $distinct < 7 || self::dateBlocks($value)
            || self::dateBlocks(substr($value, 0, 8)) || self::dateBlocks(substr($value, -8))) {
            return false;
        }

        $groups = preg_split('/[._-]+/', $base, flags: PREG_SPLIT_NO_EMPTY);
        if ($groups !== false && count($groups) === 2
            && min(strlen($groups[0]), strlen($groups[1])) >= 7
            && max(strlen($groups[0]), strlen($groups[1])) <= 15
        ) {
            return false;
        }

        $seen = [];
        $adjacent = 0;

        for ($i = 1; $i < $length; $i++) {
            $seen[substr($value, $i - 1, 2)] = true;

            if (abs(ord($value[$i]) - ord($value[$i - 1])) <= 1) {
                $adjacent++;
            }
        }

        return 5 * $adjacent < 3 * ($length - 1) && 5 * count($seen) >= 3 * ($length - 1);
    }

    /**
     * Keep the original separators when recognizing an initial or a branch code.
     * These labels may consist only of hexadecimal characters, so their business
     * structure must be checked before the more general token rules.
     */
    public static function identifier(
        #[\SensitiveParameter]
        string $base,
        #[\SensitiveParameter]
        string $value,
        int $digits,
        int $changes,
    ): bool {
        return match ($changes) {
            1 => $digits <= 6 && preg_match('/^[a-z][._-][a-z]+[._-]?[0-9]{1,6}$/D', $base) === 1,
            3 => $digits >= 7 && preg_match('/^[a-z]{2,4}[._-]?[0-9]{2,6}[._-]?[a-z]{2,4}[._-]?[0-9]{5,10}$/D', $base) === 1,
            5 => $digits >= 6 && preg_match('/^(?:[a-z]{2,4}[0-9]{2,6}){3}$/D', $value) === 1,
            default => false,
        };
    }
}

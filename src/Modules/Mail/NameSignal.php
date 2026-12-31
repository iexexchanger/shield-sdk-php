<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Mail;

/**
 * Classify one untagged ASCII name for the generated_name_signal field.
 * The exact recipient and alias family are computed separately. The caller
 * must exclude relay providers whose normal addresses look like tokens.
 *
 * @internal
 */
final class NameSignal
{
    /**
     * Decide whether the spelling supplies evidence of automatic allocation.
     * Examine structured numbers before hexadecimal patterns, then score
     * letters only when enough text survives removal of numeric groups.
     */
    public static function generated(#[\SensitiveParameter] string $base): bool
    {
        if (preg_match('/^[a-zA-Z0-9._-]{10,64}$/D', $base) !== 1) {
            return false;
        }

        $lower = strtolower($base);
        $value = str_replace(['.', '-', '_'], '', $lower);
        if (strlen($value) < 10) {
            return false;
        }

        $distinct = count(count_chars($value, 1));
        $stem = str_replace(str_split('0123456789'), '', $value);
        if ($stem === '') {
            return NumberPattern::token($lower, $value, $distinct);
        }

        $letters = strlen($stem);
        $digits = strlen($value) - $letters;
        $joined = $lower === $value;
        $changes = self::boundaries($value);
        if (NumberPattern::identifier($lower, $value, $digits, $changes)) {
            return false;
        }

        $hex = strspn($stem, 'abcdef') === $letters;
        if ($distinct < 6) {
            return $distinct === 5 && $hex && $joined && $changes >= 4 && $digits >= 2;
        }

        if ($hex) {
            $internalLetters = $joined && $digits >= 3 && $changes === 2 && $value[0] <= '9';
            $mixed = $joined && (
                ($digits >= 2 && $changes >= 3)
                || ($digits === 1 && $changes === 2 && $distinct >= 7)
            );
            $diverse = (strlen($value) >= 12 || ($joined && $distinct >= 7))
                && $digits >= 3 && $changes >= 2;

            if ($internalLetters || ($letters >= 2 && ($mixed || $diverse))) {
                return true;
            }
        }

        if ($letters >= 6 && $digits >= 2 && $changes >= 2) {
            [$ordinary, $unusual] = NameSpelling::numberedWords($value);
            if ($ordinary) {
                return false;
            }

            if ($unusual && $joined && $distinct >= 8 && ($changes >= 3 || $letters >= 8)) {
                return true;
            }
        }

        if ($letters >= 3 && $digits >= 3 && $changes >= 5) {
            return true;
        }

        if ($letters < 8) {
            if ($letters >= 3 && $digits >= 2 && $changes >= 4) {
                return true;
            }

            return $letters >= 5 && $changes === 3 && NameSpelling::transitionScore($stem) > 2 * $letters;
        }

        return NameSpelling::assess($base, $stem, $digits, $distinct, $changes, $joined);
    }

    /**
     * A single long numeric suffix has one boundary regardless of its length.
     * Count switches between letter and digit runs only after validating the
     * compact alphabet, making byte comparisons independent of the locale.
     */
    private static function boundaries(#[\SensitiveParameter] string $value): int
    {
        $count = 0;
        $length = strlen($value);

        for ($index = 1; $index < $length; $index++) {
            if (($value[$index - 1] <= '9') !== ($value[$index] <= '9')) {
                $count++;
            }
        }

        return $count;
    }
}

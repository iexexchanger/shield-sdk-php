<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Mail;

/**
 * Find the stable portion of an address family without storing a pattern.
 * The caller hashes this intermediate value with a project secret and
 * domain before attaching the result to a check.
 *
 * @internal
 */
final class MailPattern
{
    /**
     * Encode short repeating patterns by character class and allow one variable segment in
     * longer names. Exclude simple suffixes such as birth years and keep the mask compatible
     * with Go and TypeScript.
     */
    public static function mask(#[\SensitiveParameter] string $base): ?string
    {
        $shortRuns = '/^(([a-z]{1,3}[0-9]{1,2}){2,6}|([0-9]{1,2}[a-z]{1,3}){2,6})$/D';

        if (strlen($base) >= 6 && strlen($base) <= 12 && preg_match($shortRuns, $base)) {
            return '~'.strtr($base, 'abcdefghijklmnopqrstuvwxyz0123456789', str_repeat('l', 26).str_repeat('d', 10));
        }

        $mixed = '/^([a-z]{3,16}[._-])([a-z0-9]{4,20})([._-][a-z]{2,16})$/D';

        if (
            preg_match($mixed, $base, $match)
            && preg_match('/[a-z]/', $match[2])
            && preg_match('/[0-9]/', $match[2])
        ) {
            return $match[1].'#'.$match[3];
        }

        $number = '/^([a-z][a-z._-]{3,31})([0-9]{3,12})([a-z._-]{0,24})$/D';

        if (! preg_match($number, $base, $match)) {
            return null;
        }

        $letters = str_replace(['.', '_', '-'], '', $match[1].$match[3]);

        if (strlen($letters) < 5 || ($match[3] === '' && strlen($match[2]) < 5)) {
            return null;
        }

        return $match[1].'#'.$match[3];
    }
}

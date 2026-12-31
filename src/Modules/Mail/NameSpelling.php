<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Mail;

use IEXExchanger\Shield\Modules\Mail\Generated\MailGrammar;

/**
 * Compare letter sequences against the vocabulary shared with the server.
 * All transformations stay inside this calculation. Address references
 * use the original recipient and never include a normalized scoring form.
 *
 * @internal
 */
final class NameSpelling
{
    /**
     * Accumulate pair frequencies, transition weights and three-letter matches separately
     * within each word. Reset at every word boundary so digits between two names cannot
     * create a rare pair that never occurred in the input.
     *
     * @param list<string> $words
     *
     * @return array{supported: int, total: int, common: int, unseen: int, weight: int, trigram: bool}
     */
    private static function pairEvidence(#[\SensitiveParameter] array $words): array
    {
        $total = 0;
        $common = 0;
        $unseen = 0;
        $weight = 0;
        static $known = null;
        $known ??= array_fill_keys(explode(' ', MailGrammar::OBSERVED), true);

        $supported = 0;
        $trigram = false;

        foreach ($words as $word) {
            $length = strlen($word);

            for ($i = 1; $i < $length; $i++) {
                $index = (ord($word[$i - 1]) - 97) * 26 + ord($word[$i]) - 97;
                $total++;
                $weight += ord(MailGrammar::TRANSITIONS[$index]) - 64;

                if (MailGrammar::PAIRS[$index] === '2') {
                    $common++;
                } elseif (MailGrammar::PAIRS[$index] === '0') {
                    $unseen++;
                }

                if ($i >= 2) {
                    $group = substr($word, $i - 2, 3);
                    $trigram = $trigram || str_contains(MailGrammar::TRIPLES, $group);

                    if (isset($known[$group])) {
                        $supported++;
                    }
                }
            }
        }

        return compact('supported', 'total', 'common', 'unseen', 'weight', 'trigram');
    }

    /**
     * Examine the letter groups on either side of digits before scoring the entire name. The
     * first result flags a familiar spelling across the words and the second flags unusual
     * consonant or pair patterns. Two false values leave the case open for further analysis.
     *
     * @return array{bool, bool}
     */
    public static function numberedWords(#[\SensitiveParameter] string $value): array
    {
        preg_match_all('/[a-z]+/', $value, $parts);
        $words = $parts[0];

        if (count($words) < 2) {
            return [false, false];
        }

        $readable = true;
        $consonants = false;

        foreach ($words as $word) {
            $vowel = strpbrk($word, 'aeiouy') !== false;

            if (strlen($word) < 3 || !$vowel || self::transitionScore($word) > 0) {
                $readable = false;
            }

            if (strlen($word) >= 4 && !$vowel) {
                $consonants = true;
            }
        }

        $pairs = self::pairEvidence($words);
        $familiar = $pairs['unseen'] <= 1 || $pairs['weight'] <= -$pairs['total']
            || ($pairs['trigram'] && $pairs['weight'] <= 0);
        $rare = $pairs['unseen'] >= 2 || ($pairs['unseen'] > 0 && $pairs['weight'] > 2 * $pairs['total']);

        return [
            $readable && 2 * $pairs['common'] >= $pairs['total'] && $familiar,
            $consonants || (!$pairs['trigram'] && $rare),
        ];
    }

    /**
     * Account for transliterations that represent a single sound with two consonants. An
     * alternative spelling may only reduce the signal and cannot change the address used for
     * delivery.
     */
    public static function transitionScore(#[\SensitiveParameter] string $stem): int
    {
        $original = self::spellingScore($stem);
        $folded = preg_replace('/([crsd])z|([csktpgzw])h/', '$1$2', $stem);

        /*
         * Retain the score of the original spelling if the optional transliteration
         * fails. A missing alternative must not make a name appear more familiar.
         */
        if ($folded === null) {
            return $original;
        }
        $folded = str_replace('qu', 'ku', $folded);

        return $folded === $stem ? $original : min($original, self::spellingScore($folded));
    }

    /**
     * Read pair weights from a 26-by-26 table with an offset of 64. Drop the rarest
     * transition because adjacent names written without separators can introduce one unusual
     * pair.
     */
    private static function spellingScore(#[\SensitiveParameter] string $stem): int
    {
        $total = 0;
        $largest = 0;
        $length = strlen($stem);
        $consonants = 0;

        for ($i = 0; $i < $length; $i++) {
            /*
             * Common pairs can still form an unusual consonant run. Count repeated copies of one
             * consonant as a single sound for this measurement.
             */
            if (str_contains('aeiouy', $stem[$i])) {
                $consonants = 0;
            } elseif ($i === 0 || $stem[$i] !== $stem[$i - 1]) {
                $consonants++;

                if ($length >= 8 && $consonants > 2) {
                    /*
                     * A run at the start of a name cannot be the join between two words. Give that
                     * uninterrupted sequence more weight.
                     */
                    $total += $consonants === $i + 1 ? 8 : 4;
                }
            }

            if ($i === 0) {
                continue;
            }

            $row = ord($stem[$i - 1]) - 97;
            $column = ord($stem[$i]) - 97;
            $weight = ord(MailGrammar::TRANSITIONS[$row * 26 + $column]) - 64;
            $total += $weight;
            $largest = max($largest, $weight);
        }

        return $total - $largest;
    }

    /**
     * Compare letter weights with independent three-letter coverage when the
     * total score is inconclusive. Preserve the weaker reading for surnames
     * that have an expanded spelling and for high-frequency transliterations.
     */
    public static function assess(
        #[\SensitiveParameter]
        string $base,
        #[\SensitiveParameter]
        string $stem,
        int $digits,
        int $distinct,
        int $changes,
        bool $joined,
    ): bool {
        $length = strlen($stem);
        $score = self::transitionScore($stem);
        if (!$digits && $score > 0 && str_contains($stem, 'mc')) {
            $score = min($score, self::spellingScore(str_replace('mc', 'mac', $stem)));
        }

        if ($changes === 3 && $digits >= 2 && $joined && $distinct >= 8 && 2 * $score > -$length) {
            return true;
        }

        if (($changes >= 4 && $score > -$length) || ($changes >= 2 && $score > 0)) {
            return true;
        }

        if ($length < 10) {
            return false;
        }

        $year = $digits === 4 && $changes === 1
            && preg_match('/(?:19|20)[0-9]{2}$/D', str_replace(['.', '_', '-'], '', $base)) === 1;
        if ($score > ($year ? 2 : 1) * ($length - 1)) {
            return true;
        }

        if ($digits > 0 || $length < 12 || $distinct < 8) {
            return false;
        }

        if (!$joined) {
            return self::irregularFragments($base, $score);
        }

        $pairs = self::pairEvidence([$stem]);
        $scarce = 2 * $pairs['common'] < $pairs['total'];
        if ($distinct >= 10 && 2 * $score > $length && !$pairs['trigram'] && ($length >= 14 || $scarce)) {
            return true;
        }

        if ($pairs['unseen'] < 2 || 5 * $pairs['supported'] > $length - 2) {
            return false;
        }

        $folded = preg_match('/[crsd]z|[csktpgzw]h|qu/', $stem) === 1;
        if ($score >= 0) {
            return $scarce || !$folded;
        }

        /*
         * When the weights lean slightly toward a name, look for evidence
         * away from the join between names. Preserve transliterations and
         * Mc surnames even if the vocabulary lacks their final pair.
         */
        if (2 * $score <= -$length || $folded || str_contains($stem, 'mc')) {
            return false;
        }

        $last = (ord($stem[$length - 2]) - 97) * 26 + ord($stem[$length - 1]) - 97;

        return $pairs['supported'] === 0 || MailGrammar::PAIRS[$last] === '0';
    }

    /**
     * Test the words on their own before using evidence from the whole name.
     * Preserve compound surnames such as McDonald when all repeated case
     * changes follow the same capitalization rule. When case changes at least
     * three times in each of two fragments, one fragment may have familiar
     * pairs throughout. Another must show both case changes and an unseen
     * pair, and two unseen pairs must be present across all words.
     */
    private static function irregularFragments(#[\SensitiveParameter] string $base, int $score): bool
    {
        $fragments = 0;
        $sparse = 0;
        $irregular = 0;
        $alternating = 0;
        $unseen = 0;
        $compound = false;
        $irregularCase = false;

        foreach (preg_split('/[._-]+/', $base) ?: [] as $part) {
            if (strlen($part) < 4) {
                continue;
            }

            $fragments++;
            $pairs = self::pairEvidence([strtolower($part)]);
            $changes = preg_match_all('/(?<=[a-z])[A-Z]|(?<=[A-Z])[a-z]/', $part);
            if (preg_match('/^(?:[A-Z][a-z]+){2,}$/D', $part) === 1) {
                $compound = true;
            } elseif ($changes >= 2) {
                $irregularCase = true;
            }

            if ($changes >= 2 && $pairs['unseen'] > 0) {
                $irregular++;
            }

            if ($changes >= 3) {
                $alternating++;
            }
            $unseen += $pairs['unseen'];

            if ($pairs['supported'] === 0 && ($pairs['unseen'] > 0 || $pairs['weight'] > 0)) {
                $sparse++;
            }
        }

        if ($compound && !$irregularCase) {
            return false;
        }

        $mixedCase = $alternating >= 2 && $irregular > 0 && $unseen >= 2;

        return $fragments >= 3 && ($irregular >= 2 || $mixedCase || ($sparse >= 2 && $score >= 0));
    }
}

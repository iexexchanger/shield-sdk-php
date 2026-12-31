<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Validation;

use DateTimeImmutable;

/**
 * Share scalar constraints across requests and receipts. The validators inspect values
 * in their original types without converting numeric strings or truthy values.
 *
 * @internal
 */
final class Fields
{
    public const int MAX_SAFE_INTEGER = 9_007_199_254_740_991;

    /**
     * The service owns provider and DNS checks. At the boundary reject empty values,
     * invalid UTF-8 and separators that turn a domain into a URL or mailbox address.
     */
    public static function validDomain(mixed $value): bool
    {
        return is_string($value) && $value !== '' && preg_match('~[@/\s\x00-\x1f\x7f]~u', $value) === 0;
    }

    /**
     * Shield counters cross PHP and JavaScript boundaries. No implicit
     * casting is allowed, even for a numeric string or an integral float.
     */
    public static function validCounter(mixed $value, int $minimum = 0): bool
    {
        return self::inRange($value, $minimum, self::MAX_SAFE_INTEGER);
    }

    /**
     * Check inclusive bounds on the original JSON integer. Numeric strings
     * and booleans must never become valid counters through coercion.
     */
    public static function inRange(mixed $value, int $minimum, int $maximum): bool
    {
        return is_int($value) && $value >= $minimum && $value <= $maximum;
    }

    /**
     * Pseudonymous identifiers and file checksums use a lowercase hex
     * representation. Validate the complete string including its last byte.
     */
    public static function validDigest(mixed $value): bool
    {
        return is_string($value) && preg_match('/^[a-f0-9]{64}$/D', $value) === 1;
    }

    /**
     * A language becomes both a request field and an HTTP header. Reject
     * values outside the pinned contract before either representation is built.
     */
    public static function validLanguage(mixed $value): bool
    {
        return $value === 'en' || $value === 'ru';
    }

    /**
     * Parse a complete timestamp with its time zone. PHP normally accepts relative dates
     * and silently moves nonexistent calendar days into the next month.
     */
    public static function instant(mixed $text): ?DateTimeImmutable
    {
        $format = '/^(\d{4})-(\d\d)-(\d\d)T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d'
            .'(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/D';
        if (
            !is_string($text)
            || !preg_match($format, $text, $parts)
            || !checkdate((int) $parts[2], (int) $parts[3], (int) $parts[1])
        ) {
            return null;
        }

        return new DateTimeImmutable($text);
    }

    /**
     * Require the entire identifier to fit the wire alphabet and length. Check the leading
     * character separately to prevent a separator from starting an identifier.
     */
    public static function validId(mixed $id): bool
    {
        return is_string($id) && preg_match('/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$/D', $id) === 1;
    }

    /**
     * Reject blank or oversized explanatory text and control bytes. Validate Unicode before
     * presenting translated text from the response.
     */
    public static function validText(mixed $text): bool
    {
        return is_string($text) && strlen($text) <= 2048 && preg_match('/\S/u', $text)
            && !preg_match('/[\x00-\x1F\x7F]/', $text);
    }

    /**
     * Validate only members that actually occur on the wire. An explicit
     * null must pass the same predicate as any other supplied value.
     *
     * @param array<string, mixed> $record
     * @param list<string> $names Fields with the same type and constraints.
     * @param callable(mixed):bool $accepts Predicate for one supplied member.
     */
    public static function optional(array $record, array $names, callable $accepts): bool
    {
        foreach ($names as $name) {
            if (array_key_exists($name, $record) && !$accepts($record[$name])) {
                return false;
            }
        }

        return true;
    }

    /**
     * An ordered collection must have consecutive integer indexes. Check its
     * shape before iteration so a scalar cannot silently bypass validation.
     *
     * @param callable(mixed):bool $accepts Predicate for an individual entry.
     */
    public static function validList(mixed $values, callable $accepts): bool
    {
        if (!is_array($values) || !array_is_list($values)) {
            return false;
        }

        foreach ($values as $value) {
            if (!$accepts($value)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Signals in a rule trace use stable codes. They are separate from the
     * user-facing, translated explanations that accompany a decision.
     */
    public static function validCode(mixed $value): bool
    {
        return is_string($value) && preg_match('/^[A-Z0-9_]{1,64}$/D', $value) === 1;
    }

    /**
     * Check every requested counter as an exact nonnegative integer. Missing fields
     * invalidate the group rather than being reported as zero.
     *
     * @param list<array-key> $names
     */
    public static function counters(mixed $data, array $names): bool
    {
        foreach ($names as $name) {
            $number = is_array($data) ? ($data[$name] ?? null) : null;

            if (!Fields::validCounter($number)) {
                return false;
            }
        }

        return true;
    }
}

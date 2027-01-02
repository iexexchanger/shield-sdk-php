<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Http;

use IEXExchanger\Shield\ShieldException;

/**
 * Encode requests once and decode responses without losing object boundaries. Duplicate
 * keys would let consumers disagree about which decision was returned.
 *
 * @internal
 */
final class JsonDocument
{
    /**
     * Encode a validated document exactly once for all attempts. Diagnostics
     * use the default escaping because their operation key hashes these bytes.
     *
     * @param array<string, mixed> $document
     *
     * @throws ShieldException If the payload cannot be represented in JSON.
     */
    public static function encode(
        #[\SensitiveParameter]
        array $document,
        string $language,
        int $flags = 0,
    ): string {
        try {
            return json_encode($document, $flags | JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new ShieldException('invalid_payload', language: $language);
        }
    }

    /**
     * Inspect keys as well as nested values after decoding. Escaped JSON characters must
     * not allow a proxy to reflect connection details back to the caller.
     *
     * @param array<array-key, mixed> $document
     */
    public static function reflectsCredentials(
        #[\SensitiveParameter]
        array $document,
        #[\SensitiveParameter]
        string $token,
        #[\SensitiveParameter]
        ?string $route,
    ): bool {
        foreach ($document as $name => $value) {
            if (
                self::containsSecret($name, $token, $route)
                || self::containsSecret($value, $token, $route)
            ) {
                return true;
            }

            if (is_array($value) && self::reflectsCredentials($value, $token, $route)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check individual JSON strings for the credential and protected path. Numbers, null and
     * boolean values must remain in their native types during inspection.
     */
    private static function containsSecret(
        #[\SensitiveParameter]
        mixed $value,
        #[\SensitiveParameter]
        string $token,
        #[\SensitiveParameter]
        ?string $route,
    ): bool {
        return is_string($value) && (str_contains($value, $token) || ($route !== null && str_contains($value, $route)));
    }

    /**
     * Check container types before converting objects into associative arrays. PHP
     * otherwise loses the distinction between an empty list and an empty object and
     * silently accepts duplicate field names.
     *
     * @return array<string, mixed>|null A decoded object or null for an invalid envelope.
     */
    public static function decode(#[\SensitiveParameter] string $json): ?array
    {
        $object = json_decode($json, false, 32);

        if (!$object instanceof \stdClass) {
            return null;
        }

        if (!self::validCollections($object)) {
            return null;
        }

        /*
         * An assessment detail embeds additional decisions. Their evidence
         * arrays and coverage lists have the same wire types as the main
         * decision, including when all of those collections are empty.
         */
        foreach ($object->related_steps ?? [] as $step) {
            if (!$step instanceof \stdClass || !self::validCollections($step)) {
                return null;
            }
        }

        $stack = [];
        $offset = 0;
        $pattern = '~[{}]|"(?:[^"\\\\]++|\\\\.)*+"(?:\s*:)?~s';
        while (($matched = preg_match($pattern, $json, $match, PREG_OFFSET_CAPTURE, $offset)) === 1) {
            [$token, $position] = $match[0];
            $offset = $position + strlen($token);

            if ($token === '{') {
                $stack[] = [];
            } elseif ($token === '}') {
                array_pop($stack);
            } elseif (str_ends_with($token, ':')) {
                $name = json_decode(substr($token, 0, -1));
                $index = count($stack) - 1;

                if (!is_string($name) || isset($stack[$index][$name])) {
                    return null;
                }
                $stack[$index][$name] = true;
            }
        }

        return $matched === 0 && $stack === [] ? json_decode($json, true, 32) : null;
    }

    /**
     * Check named collections while JSON objects still have their own type.
     * The later associative representation cannot distinguish an empty
     * object from an empty list or preserve numeric-only object keys.
     */
    private static function validCollections(\stdClass $object): bool
    {
        $collections = ['checks', 'categories', 'reasons', 'marks', 'thresholds', 'levels', 'band_names', 'items'];

        foreach ($collections as $name) {
            if (property_exists($object, $name) && !is_array($object->{$name})) {
                return false;
            }
        }

        return true;
    }
}

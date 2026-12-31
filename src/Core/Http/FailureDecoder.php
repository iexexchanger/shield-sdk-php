<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Http;

use IEXExchanger\Shield\ShieldException;

/**
 * Reduce a failed HTTP exchange to safe local recovery information.
 * No response body, endpoint or arbitrary upstream message is retained.
 *
 * @internal
 */
final class FailureDecoder
{
    /**
     * Translate a failed operation into local error metadata. Keep only recognized codes and
     * validated retry instructions, since the response body may contain identifying data.
     */
    public static function decode(
        int $status,
        #[\SensitiveParameter]
        string $data,
        string $hint,
        string $language,
    ): ShieldException {
        $error = JsonDocument::decode($data);
        /*
         * An intermediary may send HTML during an outage. A JSON list,
         * scalar or ambiguous object is a malformed error envelope. Do not
         * discard its contents and infer permission to retry from HTTP 5xx.
         */
        $code = $error['code'] ?? null;

        if (
            !preg_match('//u', $data)
            || ($error === null && json_validate($data))
            || (array_key_exists('status', $error ?? []) && $error['status'] !== $status)
            || (array_key_exists('code', $error ?? []) && !is_string($code))
            || ($code === 'quota_exhausted' && ($status !== 429 || ($error['retryable'] ?? null) !== false))
            || (array_key_exists('retryable', $error ?? []) && !is_bool($error['retryable']))
        ) {
            throw new ShieldException('invalid_response', $status, language: $language);
        }

        if ($status === 429) {
            $delay = self::rateLimitDelay($code, $hint);
            $retry = $delay !== null && ($error['retryable'] ?? false) === true;
        } else {
            $delay = self::retryDelay($hint);
            $retry = $status >= 500 && ($error['retryable'] ?? true) === true;
        }

        return new ShieldException(
            'request_failed',
            $status,
            $retry,
            $delay ?? 0,
            language: $language,
            problem: $code,
        );
    }

    /**
     * Only known transient Shield limits have a default backoff. An unclassified proxy
     * response needs an explicit delay, including an explicit zero.
     */
    private static function rateLimitDelay(?string $code, string $hint): ?int
    {
        $fallback = match ($code) {
            'rate_limited' => 60_000,
            'capacity_exceeded' => 1_000,
            default => null,
        };
        if ($code !== null && $fallback === null) {
            return null;
        }

        return $hint === '' ? $fallback : self::retryDelay($hint);
    }

    /**
     * Parse seconds or an exact GMT HTTP date. An invalid instruction must outlast the
     * entire request deadline to prevent immediate replay.
     */
    private static function retryDelay(string $hint): int
    {
        if ($hint === '') {
            return 0;
        }

        if (ctype_digit($hint)) {
            return min(2147483, (int) $hint) * 1000;
        }

        $time = strtotime($hint);

        if ($time === false || gmdate('D, d M Y H:i:s \G\M\T', $time) !== $hint) {
            return 2147483000;
        }

        return (int) min(2147483000, ceil(max(0, $time - microtime(true)) * 1000));
    }
}

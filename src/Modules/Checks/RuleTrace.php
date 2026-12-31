<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Core\Validation\Fields;

/**
 * Check the recorded path from the baseline decision to a candidate policy. The trace is
 * diagnostic and cannot override the decision returned by Shield.
 *
 * @internal
 */
final class RuleTrace
{
    /**
     * Validate the rollout group, determining signal and both candidate
     * and baseline decisions. Each trace entry needs a signal and
     * status. Counted and excluded lists preserve the distinction
     * between rules that contributed and those that were only observed.
     *
     * @param array<string, mixed> $body
     */
    public static function accepts(array $body): bool
    {
        if (!array_key_exists('rule_trace', $body)) {
            return true;
        }

        $trace = $body['rule_trace'];

        if (
            !is_array($trace)
            || !in_array($trace['group'] ?? null, ['pilot', 'control', 'shadow', 'live'], true)
            || !Fields::validCode($trace['determining'] ?? null)
        ) {
            return false;
        }

        foreach (['baseline', 'candidate'] as $field) {
            if (!is_string($trace[$field] ?? null) || Decision::tryFrom($trace[$field]) === null) {
                return false;
            }
        }

        foreach (['entries', 'counted', 'excluded'] as $field) {
            if (!is_array($trace[$field] ?? null) || !array_is_list($trace[$field])) {
                return false;
            }
        }

        foreach ($trace['entries'] as $entry) {
            if (!is_array($entry) || !Fields::validCode($entry['signal'] ?? null)
                || !is_string($entry['status'] ?? null) || !preg_match('/^[a-z_]{1,64}$/D', $entry['status'])) {
                return false;
            }
        }

        foreach ([...$trace['counted'], ...$trace['excluded']] as $signal) {
            if (!Fields::validCode($signal)) {
                return false;
            }
        }

        return true;
    }
}

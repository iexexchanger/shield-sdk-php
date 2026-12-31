<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use InvalidArgumentException;

/**
 * Estimate usage from local counters. A forecast never grants capacity or replaces a
 * current quota response from the service.
 */
trait UsageForecast
{
    /**
     * Compare adjacent windows of identical duration. Exclude partial intervals so the
     * trend does not depend on the time the dashboard was opened.
     *
     * @return array{
     *     status: 'exhausted'|'forecast'|'low'|'normal',
     *     remaining: int,
     *     seconds_left: int|null,
     *     anomaly: bool
     * }
     */
    public function forecast(
        int $limit,
        int $approved,
        int $used,
        int $elapsed,
        int $period,
        int $recent = 0,
        int $previous = 0,
    ): array {
        foreach ([$limit, $approved, $used, $recent, $previous] as $value) {
            if ($value < 0 || $value > 2147483647) {
                throw new InvalidArgumentException('invalid_usage');
            }
        }

        if ($elapsed < 0 || $period < 1 || $elapsed > $period || $period > 32 * 86400) {
            throw new InvalidArgumentException('invalid_usage_window');
        }

        $ceiling = min($limit, $approved);
        $remaining = max(0, $ceiling - $used);
        $seconds = $used && $elapsed ? intdiv($remaining * $elapsed, $used) : null;
        $status = match (true) {
            $remaining === 0 => 'exhausted',
            $seconds !== null && $seconds < $period - $elapsed => 'forecast',
            $remaining * 10 <= $ceiling => 'low',
            default => 'normal',
        };

        return [
            'status' => $status,
            'remaining' => $remaining,
            'seconds_left' => $remaining === 0 ? 0 : $seconds,
            'anomaly' => $previous > 0 && $recent >= 20 && $recent >= 3 * $previous,
        ];
    }
}

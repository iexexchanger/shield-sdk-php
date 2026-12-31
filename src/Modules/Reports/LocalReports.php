<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

/**
 * Estimate consumption from application counters and compare adjacent
 * usage windows. This module cannot fetch the current project balance,
 * historical snapshots or individual customer records.
 */
final readonly class LocalReports
{
    use UsageForecast;
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Diagnostics;

/**
 * Inspect aggregate counters for a closed monitoring period. Local
 * operators can identify missing outcomes and delayed receipts without
 * publishing the snapshot to the service.
 */
final readonly class LocalDiagnostics
{
    use DiagnosticSnapshots;
}

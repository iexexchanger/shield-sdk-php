<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Diagnostics;

use IEXExchanger\Shield\Core\Protocol\Dispatcher;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\ShieldException;

/**
 * Publish one closed diagnostic interval at a time. Validate the aggregate counters
 * before generating the operation key from the encoded request.
 *
 * @phpstan-import-type Snapshot from DiagnosticSnapshots
 */
final readonly class Diagnostics
{
    use DiagnosticSnapshots;

    /**
     * Share the connection's dispatcher with other modules while keeping the diagnostic
     * payload limited to site aggregates. Construction leaves the reporting interval and
     * submission schedule to the application.
     *
     * @internal
     */
    public function __construct(
        /**
         * Connection responsible for submitting a closed interval and validating its receipt.
         * Local inspection of the same snapshot does not access the dispatcher.
         */
        private Dispatcher $dispatcher,
    ) {
    }

    /**
     * Submit one snapshot covering completed hours and check its receipt. The operation key
     * depends on the exact JSON bytes. Preserve field order and values when retrying an
     * uncertain submission, since changing either can produce a different key.
     *
     * @param Snapshot $snapshot
     *
     * @throws ShieldException If the snapshot or its receipt is invalid.
     */
    public function publish(#[\SensitiveParameter] array $snapshot): void
    {
        $this->dispatcher->send(Operation::SubmitSiteDiagnostics, $snapshot);
    }
}

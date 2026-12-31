<?php

declare(strict_types=1);

namespace IEXExchanger\Shield;

use IEXExchanger\Shield\Modules\ApplicationModules;
use IEXExchanger\Shield\Modules\Checks\LocalChecks;
use IEXExchanger\Shield\Modules\Diagnostics\LocalDiagnostics;
use IEXExchanger\Shield\Modules\Events\LocalEvents;
use IEXExchanger\Shield\Modules\Mail\LocalMail;
use IEXExchanger\Shield\Modules\Reports\LocalReports;

/**
 * The capability set returned by Shield::local().
 *
 * The concrete types expose only operations available to an offline
 * process. No property can dispatch a check, acknowledge an event, publish
 * a snapshot or start an export. Callers supply their own application
 * secrets, database transactions and callbacks when a local operation
 * needs them.
 */
final readonly class LocalShield extends ApplicationModules
{
    public LocalChecks $checks;

    public LocalEvents $events;

    public LocalMail $mail;

    public LocalDiagnostics $diagnostics;

    public LocalReports $reports;

    /**
     * Construct independent modules without reading worker configuration.
     * No transport is passed through this object, even when the same
     * application also has a connected Shield instance.
     *
     * @internal Obtain the complete set through Shield::local().
     */
    public function __construct()
    {
        $this->checks = new LocalChecks();
        $this->events = new LocalEvents();
        $this->mail = new LocalMail();
        $this->diagnostics = new LocalDiagnostics();
        $this->reports = new LocalReports();
        parent::__construct();
    }
}

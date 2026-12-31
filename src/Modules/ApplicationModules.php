<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules;

use IEXExchanger\Shield\Modules\Exchange\Exchange;
use IEXExchanger\Shield\Modules\Integration\Integration;
use IEXExchanger\Shield\Modules\Network\Network;
use IEXExchanger\Shield\Modules\Registration\Registration;
use IEXExchanger\Shield\Modules\Webhooks\Webhooks;

/**
 * Application-side modules shared by the connected and offline entry points.
 * None accepts an HTTP dispatcher. Adding a local capability here makes it
 * available to workers without changing which operations can contact Shield.
 *
 * @internal
 */
abstract readonly class ApplicationModules
{
    /**
     * Resolve a visitor address using trusted proxy settings, then build
     * the network evidence for a check. No remote lookup runs here.
     */
    public Network $network;

    /**
     * Build signup evidence and later privilege checks linked to the
     * same registration. Keep the session references with the account.
     */
    public Registration $registration;

    /**
     * Track reserve intents in the application's transaction so a repeated
     * operation uses the same reservation and accounting identity.
     */
    public Exchange $exchange;

    /**
     * Prepare durable handoffs to a worker. The application owns the
     * journal and chooses when to persist and replay each operation.
     */
    public Integration $integration;

    /**
     * Verify signed callbacks from their original bytes and derive local
     * message references before matching delivery outcomes to a sender.
     */
    public Webhooks $webhooks;

    /**
     * Initialize each read-only property once during construction. Workers
     * receive independent module objects without inheriting another site's
     * transport, credentials or process-wide mutable state.
     */
    protected function __construct()
    {
        $this->network = new Network();
        $this->registration = new Registration();
        $this->exchange = new Exchange();
        $this->integration = new Integration();
        $this->webhooks = new Webhooks();
    }
}

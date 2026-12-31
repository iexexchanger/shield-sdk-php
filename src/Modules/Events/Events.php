<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Events;

use IEXExchanger\Shield\Core\Protocol\Dispatcher;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\ShieldException;

/**
 * Submit committed outcomes and verify that the acknowledgement identifies the event
 * sent by this caller. Keep the original payload for ambiguous delivery failures.
 *
 * @phpstan-import-type EventFields from \IEXExchanger\Shield\Modules\Integration\Envelope
 */
final readonly class Events
{
    use EventValidation;

    /**
     * Bind event submission to the dispatcher for this connection.
     * The application selects the appropriate connection for the
     * producer before a worker starts delivering its outbox.
     *
     * @internal
     */
    public function __construct(private Dispatcher $dispatcher)
    {
    }

    /**
     * Send a committed outcome and verify that the receipt identifies the same event. Keep
     * the outbox entry until that receipt arrives. If the worker loses the response, retry
     * with the original payload, policy version and operation key.
     *
     * @param EventFields $event
     *
     * @return EventReceipt Confirmation for the exact event ID delivered by this call.
     *
     * @throws ShieldException If transmission or receipt validation fails.
     */
    public function send(
        #[\SensitiveParameter]
        array $event,
        string $key,
        ?string $language = null,
    ): EventReceipt {
        $receipt = $this->dispatcher->send(Operation::Event, $event, $key, $language);

        return new EventReceipt(
            eventId: $receipt['event_id'],
            code: $receipt['code'],
            language: $receipt['language'],
            message: $receipt['message'],
        );
    }
}

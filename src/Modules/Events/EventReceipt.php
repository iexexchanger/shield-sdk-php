<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Events;

/**
 * Acknowledgement for one committed event in the site's delivery queue.
 * Mark only the matching event as delivered. Other events from the same
 * attempt can still be waiting for their own acknowledgements.
 *
 * @see Events::send()
 */
final readonly class EventReceipt
{
    /**
     * Keep the machine code separate from the localized confirmation.
     * A translated message can change when a worker replays an event
     * using a different language.
     *
     * @param string $eventId Identifier matched to the exact event sent.
     * @param string $code Stable acknowledgement code.
     * @param string $language Language confirmed by the service.
     * @param string $message Localized confirmation for the operator.
     */
    public function __construct(
        public string $eventId,
        public string $code,
        public string $language,
        public string $message,
    ) {
    }
}

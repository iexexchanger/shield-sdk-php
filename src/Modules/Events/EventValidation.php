<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Events;

use IEXExchanger\Shield\Core\Protocol\CommandSchema;
use IEXExchanger\Shield\Core\Protocol\Operation;
use SensitiveParameter;

/**
 * Check an event in the process that records the business outcome.
 * The producer can validate the payload before committing it to the
 * outbox even when only the delivery worker has API credentials.
 */
trait EventValidation
{
    /**
     * Check event fields and their relationships, including the declared
     * source, stream position and any delivery details. Use this before
     * queueing. The result describes local schema compatibility and
     * provides no evidence that Shield has received the event.
     *
     * @param array<string, mixed> $event Server-prepared fields.
     */
    public function accepts(#[SensitiveParameter] array $event): bool
    {
        return CommandSchema::accepts(Operation::Event, $event);
    }
}

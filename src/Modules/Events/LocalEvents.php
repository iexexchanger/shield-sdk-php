<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Events;

/**
 * Validate an outcome before adding it to the application outbox.
 * The result describes its local shape. Only a connected worker can
 * acknowledge delivery of the stored event.
 */
final readonly class LocalEvents
{
    use EventValidation;
}

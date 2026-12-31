<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

/**
 * Prepare a registration or order for later delivery and validate its
 * signal groups. The resulting document has no authorization effect.
 * A connected worker must still obtain and check the decision.
 */
final readonly class LocalChecks
{
    use CheckPreparation;

    /**
     * Offline preparation uses the SDK default for validation messages.
     * No environment variable or project setting is required to build a
     * repeatable attempt for a connected worker.
     *
     * @internal Access through Shield::local()->checks.
     */
    public function __construct()
    {
        $this->screeningLanguage = 'en';
    }
}

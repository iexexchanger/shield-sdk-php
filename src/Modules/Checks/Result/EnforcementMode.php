<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks\Result;

/**
 * Determines whether the project applies the server recommendation.
 * A shadow verdict records what Shield would have decided. The local
 * application remains responsible for its own admission checks in both modes.
 *
 * @see Verdict::permits()
 */
enum EnforcementMode: string
{
    case Enforce = 'enforce';
    case Shadow = 'shadow';
}

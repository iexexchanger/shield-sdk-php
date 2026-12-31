<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

/**
 * Identify the action returned for a single assessment step. Verification and review require
 * a follow-up step. A limit carries a retry interval. Consult the containing assessment for
 * the current mode and expiry before enforcing any outcome.
 */
enum Decision: string
{
    case Allow = 'allow';
    case Block = 'block';
    case Limit = 'limit';
    case Verify = 'verify_email';
    case Review = 'review';
}

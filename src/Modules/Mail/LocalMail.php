<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Mail;

/**
 * Extract mailbox features, prepare neutral form receipts and manage
 * application-owned delivery permits. This module can run on a worker
 * that has no permission to fetch the project's delivery policy.
 */
final readonly class LocalMail
{
    use LocalMailOperations;
}

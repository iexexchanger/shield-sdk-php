<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Exchange;

use InvalidArgumentException;
use LogicException;
use PDO;

/**
 * Prepare a quote for a reserve check or release a hold on an existing order. The
 * application owns the PostgreSQL transaction and the Shield assessment. This module
 * connects those steps using the order and project identifiers.
 */
final readonly class Exchange
{
    /**
     * Create a local intent from the server's saved quote. Express the amount as a positive
     * integer string in the smallest currency unit and use a Unix timestamp for expiry.
     * Issue a new quote identifier when fees, rate or payment network change. The returned
     * intent still needs a claim and a valid assessment before a hold.
     *
     * @param array{project:string,operation:string,actor:string,quote:string,direction:string,recipient:string,units:string,valid_until:int} $terms
     *
     * @throws InvalidArgumentException If the terms or reference secret are invalid.
     */
    public function reserve(
        #[\SensitiveParameter]
        array $terms,
        #[\SensitiveParameter]
        string $secret,
    ): ReserveIntent {
        return new ReserveIntent($terms, $secret);
    }

    /**
     * Release a previously recorded hold as part of the transaction that updates the
     * payment. Read the project and order identifiers from the reconciled order. This path
     * remains available when the application has paused new orders.
     *
     * @throws LogicException If the transaction or identifiers are invalid.
     */
    public function release(PDO $db, string $project, string $order): string
    {
        return ReserveIntent::release($db, $project, $order);
    }

    /**
     * Choose whether to keep an order waiting or deny a reserve when no usable assessment
     * arrived. Pass the site's failure policy and the recorded failure code. Neither result
     * permits the application to place a hold.
     *
     * @return 'wait'|'deny'
     */
    public function failureAction(string $policy, string $failure): string
    {
        return ReserveIntent::failureAction($policy, $failure);
    }
}

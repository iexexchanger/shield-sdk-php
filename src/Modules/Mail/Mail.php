<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Mail;

use IEXExchanger\Shield\Core\Protocol\Dispatcher;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\ShieldException;

/**
 * Combine local mailbox and delivery tools with policy synchronization for a mail node. The
 * node can fetch and acknowledge policy versions independently of the workers that prepare
 * addresses and process individual messages.
 */
final readonly class Mail
{
    use LocalMailOperations;

    /**
     * Bind policy operations to this connection's endpoint, credentials and language. The
     * shared mail helpers perform their own local work without reading the connection or
     * requesting a policy update.
     *
     * @internal
     */
    public function __construct(
        /**
         * Connection that submits policy fetches and installation
         * acknowledgements. A worker uses the same project settings
         * for both operations while it applies a policy revision.
         */
        private Dispatcher $dispatcher,
    ) {
    }

    /**
     * Fetch the current policy for one node before opening a delivery transaction. The
     * response must identify that node and still be valid when received. Store the verified
     * policy locally, then use a separate operation key to acknowledge its installation.
     */
    public function policy(string $nodeRef, string $key): MailNodePolicy
    {
        return $this->dispatcher->send(Operation::MailPolicy, ['node_ref' => $nodeRef], $key);
    }

    /**
     * Report the node and version that the worker has committed locally. The SDK checks
     * expiry again before dispatch and verifies the receipt against both identifiers. A
     * failed acknowledgement leaves synchronization unconfirmed.
     *
     * @throws ShieldException If the policy expired, delivery failed or the receipt does not match.
     */
    public function acknowledge(MailNodePolicy $policy, string $key): void
    {
        if ($policy->expiresAt->getTimestamp() <= time()) {
            throw new ShieldException('expired', language: $this->dispatcher->language());
        }

        $input = ['node_ref' => $policy->nodeRef, 'version' => $policy->version];
        $this->dispatcher->send(Operation::AcknowledgeMailPolicy, $input, $key);
    }
}

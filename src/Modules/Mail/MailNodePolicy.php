<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Mail;

use DateTimeImmutable;
use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Modules\Mail\Generated\MailProviders;
use IEXExchanger\Shield\ShieldException;

/**
 * Hold the verified settings for one mail node and one policy revision. A worker can check a
 * provider against this snapshot at send time, when a policy that was current at queue time
 * may already have expired.
 */
final readonly class MailNodePolicy
{
    /**
     * Keep one verified policy snapshot for this node. The provider list is sorted before
     * construction so equivalent policies have a stable representation.
     *
     * @param list<string> $pausedProviders Provider identifiers excluded from delivery.
     */
    private function __construct(
        /**
         * Identifier of the mail node that requested these settings. The installation receipt
         * must refer to this node and the exact revision that it stored.
         */
        public string $nodeRef,

        /**
         * Positive revision number assigned by Shield to this policy. Persist it with the
         * settings so a worker can acknowledge the installed revision after a restart.
         */
        public int $version,

        /**
         * Absolute instant at which the worker must stop using these
         * settings. Delivery checks and acknowledgements both compare
         * the deadline against the current Unix time in seconds.
         */
        public DateTimeImmutable $expiresAt,

        /**
         * Whether the node may deliver mail under this policy. An enabled node still checks
         * the deadline and the provider-specific pause list for each message.
         */
        public bool $enabled,

        /**
         * Sorted list of distinct provider identifiers excluded from delivery. A pause
         * applies to every registered domain for that provider. An empty list leaves only the
         * node and expiry checks for recognized providers.
         */
        public array $pausedProviders,
    ) {
    }

    /**
     * Bind the policy to the requesting node and check provider identifiers before exposing
     * it. Reject a snapshot that expired while in transit.
     *
     * @param array<string, mixed> $data Decoded response before validating the node and policy fields.
     *
     * @throws ShieldException If the response is malformed, mismatched or expired.
     */
    public static function fromResponse(string $node, array $data, string $language = 'en'): self
    {
        $expires = Fields::instant($data['expires_at'] ?? null);
        $providers = $data['paused_providers'] ?? null;

        if (
            count($data) !== 5
            || ($data['node_ref'] ?? null) !== $node
            || !Fields::validCounter($data['version'] ?? null, 1)
            || !is_bool($data['enabled'] ?? null)
            || !$expires
            || !is_array($providers)
            || !array_is_list($providers)
            || count($providers) > 256
        ) {
            throw new ShieldException('invalid_response', language: $language);
        }

        $seen = [];

        foreach ($providers as $id) {
            if (!is_string($id) || !preg_match('/^[a-z0-9][a-z0-9_-]{0,63}$/D', $id) || isset($seen[$id])) {
                throw new ShieldException('invalid_response', language: $language);
            }
            $seen[$id] = true;
        }

        if ($expires->getTimestamp() <= time()) {
            throw new ShieldException('expired', language: $language);
        }
        sort($providers, SORT_STRING);

        return new self(
            nodeRef: $node,
            version: $data['version'],
            expiresAt: $expires,
            enabled: $data['enabled'],
            pausedProviders: $providers,
        );
    }

    /**
     * Look up the normalized domain in the bundled provider rules each time a worker is
     * ready to send. Return true only while the node is enabled, the policy is current and
     * the identified provider is absent from the pause list.
     */
    public function activeFor(string $domain): bool
    {
        $provider = MailProviders::RULES[strtolower($domain)]['id'] ?? null;

        return $this->enabled && $this->expiresAt->getTimestamp() > time()
            && $provider !== null && !in_array($provider, $this->pausedProviders, true);
    }
}

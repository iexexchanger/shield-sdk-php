<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks\Result;

use DateTimeImmutable;

/**
 * Observation returned by a standalone email or IP lookup.
 *
 * This result describes a signal only. To decide whether to create an order
 * or an account, submit the operation through the assessment endpoint.
 *
 * @see \IEXExchanger\Shield\Modules\Checks\Checks::email()
 * @see \IEXExchanger\Shield\Modules\Checks\Checks::ip()
 */
final readonly class Inspection
{
    /**
     * Keep the check identifier separate from assessment and event IDs.
     * A network lookup normally omits the mail sections altogether.
     *
     * @param string $id Identifier of the standalone lookup.
     * @param int $policyVersion Revision used to interpret the signal.
     * @param DateTimeImmutable $checkedAt Server time of the observation.
     * @param string $language Confirmed response locale.
     * @param string $message Summary for the operator.
     * @param list<CheckResult> $checks Individual check results in response order.
     * @param list<array<string, mixed>>|null $mailEvidence Source-specific mailbox observations.
     * @param array<string, mixed>|null $mailAliases Aggregate alias counts, when applicable.
     * @param array<string, mixed>|null $mailWave Recent activity for the same mail domain.
     */
    public function __construct(
        public string $id,
        public int $policyVersion,
        public DateTimeImmutable $checkedAt,
        public string $language,
        public string $message,
        public array $checks,
        public ?array $mailEvidence,
        public ?array $mailAliases,
        public ?array $mailWave,
    ) {
    }
}

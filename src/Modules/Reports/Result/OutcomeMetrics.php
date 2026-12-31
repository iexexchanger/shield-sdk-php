<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports\Result;

use SensitiveParameter;

/**
 * Describe the outcome evidence available for a reporting interval. Classification can
 * change when later reviews or corrections become visible.
 */
final readonly class OutcomeMetrics
{
    /**
     * Preserve the classification status with its counts. A provisional interval may still
     * gain known outcomes after the snapshot closes.
     */
    private function __construct(
        /**
         * Classification state of the period. A provisional status warns readers that
         * additional outcomes can still change the distribution.
         */
        public string $status,

        /**
         * Cases already confirmed as abuse at the snapshot cutoff. Unknown and pending
         * outcomes do not add to this count.
         */
        public int $confirmedAbuse,

        /**
         * Number of records whose outcome is known. A null value means the service omitted
         * this denominator for the selected report.
         */
        public ?int $known,
    ) {
    }

    /**
     * Read confirmed abuse and the optional count of all known labels. Leave the
     * denominator absent when the service supplied only confirmed cases.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            status: $data['status'],
            confirmedAbuse: $data['confirmed_abuse'],
            known: $data['known'] ?? null,
        );
    }
}

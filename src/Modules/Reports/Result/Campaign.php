<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports\Result;

use DateTimeImmutable;
use SensitiveParameter;

/**
 * Identify one campaign in a list of correlated activity. Its identifier remains usable for
 * a separate detail lookup on the same reporting connection.
 */
final readonly class Campaign
{
    /**
     * Carry the campaign identifier and attempt total with the observed interval. The
     * optional boundaries can be absent from a minimal list response.
     */
    private function __construct(
        /**
         * Identifier used to retrieve the daily breakdown for this campaign. It remains
         * independent of the display labels attached by an operator.
         */
        public string $campaignId,

        /**
         * Number of correlated attempts in the returned campaign. Distinct attempts can
         * originate from the same application user.
         */
        public int $attempts,

        /**
         * First recorded observation in the campaign. Null means the brief did not include
         * the opening timestamp.
         */
        public ?DateTimeImmutable $from,

        /**
         * Most recent observation known when the campaign snapshot was created. Null means
         * the closing timestamp was omitted.
         */
        public ?DateTimeImmutable $to,
    ) {
    }

    /**
     * Read campaign totals from the validated page and preserve the first and last observed
     * times when the server supplied them.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            campaignId: $data['campaign_id'],
            attempts: $data['attempts'],
            from: isset($data['from']) ? new DateTimeImmutable($data['from']) : null,
            to: isset($data['to']) ? new DateTimeImmutable($data['to']) : null,
        );
    }
}

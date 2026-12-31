<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use SensitiveParameter;

/**
 * Provide the daily activity map for a single requested campaign. Keep the snapshot cutoff
 * with the totals when reviewing a campaign that may still be active.
 */
final readonly class CampaignDetail
{
    /**
     * Associate daily counts with the campaign returned by the service. Days omitted by the
     * server remain absent from the map.
     *
     * @param array<string, int> $daily
     */
    private function __construct(
        /**
         * Observation time for the campaign detail. A separately requested list can
         * describe an earlier state of the same campaign.
         */
        public ReportSnapshot $snapshot,

        /**
         * Verified identifier of the selected campaign. Use it to link the detail view to
         * its original list record.
         */
        public string $campaignId,

        /**
         * Total attempts attributed to this campaign. Several attempts can fall on the same
         * calendar date in the daily distribution.
         */
        public int $attempts,

        /**
         * Attempt totals keyed by reporting date. The date labels use the report time zone
         * and remain independent of the PHP process time zone.
         */
        public array $daily,
    ) {
    }

    /**
     * Preserve the published calendar keys and their counts without converting them to
     * local timestamps that could shift a reporting date.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            snapshot: ReportSnapshot::fromValidated($data),
            campaignId: $data['campaign_id'],
            attempts: $data['attempts'],
            daily: $data['daily'],
        );
    }
}

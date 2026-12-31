<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports\Result;

use SensitiveParameter;

/**
 * Explain which observations were usable when the service evaluated the attempt. The
 * individual reason lists can overlap and should be read alongside the measured totals.
 */
final readonly class DataQuality
{
    /**
     * Keep counts, source problems and conflict indicators together. They describe the
     * conditions at evaluation time even if the sources have since recovered.
     *
     * @param list<string> $missing
     * @param list<string> $unavailable
     * @param list<string> $stale
     */
    private function __construct(
        /**
         * Applicable checks with a known result at evaluation time. This count cannot
         * exceed the number of applicable checks.
         */
        public int $known,

        /**
         * Checks that could apply to this action. Disabled and inapplicable checks do not
         * increase the known coverage count.
         */
        public int $applicable,

        /**
         * Signal identifiers absent from the submitted evidence. An empty list means no
         * missing input was reported.
         */
        public array $missing,

        /**
         * Sources whose result could not be obtained during evaluation. These differ from
         * inputs omitted by the calling application.
         */
        public array $unavailable,

        /**
         * Measurements that were already too old when the assessment ran. Their age is
         * relative to evaluation time.
         */
        public array $stale,

        /**
         * Whether the available Tor observations disagreed. A conflict cannot establish
         * either a positive or a negative finding.
         */
        public bool $torConflict,

        /**
         * Whether the campaign analysis reached a limit. A true value warns operators that
         * the related evidence can be incomplete.
         */
        public bool $campaignTruncated,
    ) {
    }

    /**
     * Read the verified counts and keep the original reason order. A signal can be missing,
     * temporarily unavailable or too old to support a decision.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            known: $data['known'],
            applicable: $data['applicable'],
            missing: $data['missing'],
            unavailable: $data['unavailable'],
            stale: $data['stale'],
            torConflict: $data['tor_conflict'],
            campaignTruncated: $data['campaign_truncated'],
        );
    }
}

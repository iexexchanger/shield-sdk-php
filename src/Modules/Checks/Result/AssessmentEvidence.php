<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks\Result;

/**
 * Observations associated with a single assessment.
 *
 * Each optional section comes from a different source. Preserve an absent
 * source separately from an empty observation list. Never derive a second
 * admission decision from one matching check or a model prediction.
 */
final readonly class AssessmentEvidence
{
    /**
     * Keep check results in service order. Campaign labels and model details
     * explain how the assessment was reached, including cases where a model
     * abstained or an automatic intervention was withheld.
     *
     * @param list<CheckResult> $checks Checks for this step.
     * @param list<array<string, mixed>>|null $mail Domain and mailbox observations.
     * @param list<array<string, mixed>>|null $network Network provider observations.
     * @param array<string, mixed>|null $aliases Aggregate address variants and coverage.
     * @param array<string, mixed>|null $wave Correlated registrations for this domain.
     * @param array<string, mixed>|null $infrastructure Resolved network and mail providers.
     * @param array<string, mixed>|null $trace Rule contributions and exclusions.
     * @param array<string, mixed>|null $protection Proposed action and application status.
     * @param array<string, mixed>|null $model Version, probability and rollout metadata.
     * @param string|null $modelAbstention Reason the model withheld a prediction.
     * @param list<string>|null $missingSignals Inputs that were unavailable.
     * @param bool|null $torConflict Whether network sources disagreed about Tor.
     * @param string|null $campaignId Reference for a campaign detail request.
     * @param list<string>|null $campaignReasons Signals that linked this attempt.
     * @param list<string>|null $campaignMessages Localized campaign explanations.
     * @param bool|null $campaignTruncated Whether the campaign view was incomplete.
     */
    public function __construct(
        public array $checks,
        public ?array $mail,
        public ?array $network,
        public ?array $aliases,
        public ?array $wave,
        public ?array $infrastructure,
        public ?array $trace,
        public ?array $protection,
        public ?array $model,
        public ?string $modelAbstention,
        public ?array $missingSignals,
        public ?bool $torConflict,
        public ?string $campaignId,
        public ?array $campaignReasons,
        public ?array $campaignMessages,
        public ?bool $campaignTruncated,
    ) {
    }
}

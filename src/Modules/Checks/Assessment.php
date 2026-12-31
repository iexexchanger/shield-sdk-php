<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Modules\Checks\Result\AssessmentContext;
use IEXExchanger\Shield\Modules\Checks\Result\AssessmentEvidence;
use IEXExchanger\Shield\Modules\Checks\Result\Explanation;
use IEXExchanger\Shield\Modules\Checks\Result\RiskProfile;
use IEXExchanger\Shield\Modules\Checks\Result\Verdict;

/**
 * Result of screening one step of a registration, order or mail delivery.
 *
 * Use the verdict at commit time. Keep the ID with the application record
 * to report its outcome later. Risk and evidence explain the decision and
 * never grant permission to bypass it.
 *
 * @see Checks::screen()
 * @see Checks::assess()
 * @see Verdict::permits()
 */
final readonly class Assessment
{
    /**
     * Assemble a decision from values already matched to the submitted step.
     * Required fields have no fallbacks. An incomplete response cannot become
     * an assessment through a default ID, language or decision.
     *
     * @param string $id Server identifier used by events and detail reports.
     * @param AssessmentContext $context Operation and policy evaluated by Shield.
     * @param Verdict $verdict Time-limited instruction for this operation.
     * @param RiskProfile $risk Measured risk or an explicitly unassessed state.
     * @param Explanation $explanation Localized message and stable reason codes.
     * @param AssessmentEvidence $evidence Observations behind the decision.
     *
     * @internal Applications obtain this record from the checks module.
     */
    public function __construct(
        public string $id,
        public AssessmentContext $context,
        public Verdict $verdict,
        public RiskProfile $risk,
        public Explanation $explanation,
        public AssessmentEvidence $evidence,
    ) {
    }
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks\Result;

/**
 * Contributions recorded before the server caps the overall score.
 * All four dimensions are present together. A missing breakdown on a
 * RiskProfile means no measurement was available for the attempt.
 */
final readonly class RiskBreakdown
{
    /**
     * Preserve independent point totals so a dashboard can explain
     * a high score without trying to reproduce the server's policy.
     *
     * @param int $email Address, domain and provider signals.
     * @param int $network Address reputation and network observations.
     * @param int $behavior Patterns in request frequency and automation.
     * @param int $history Outcomes associated with earlier operations.
     */
    public function __construct(
        public int $email,
        public int $network,
        public int $behavior,
        public int $history,
    ) {
    }
}

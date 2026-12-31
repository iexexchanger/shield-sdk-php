<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks\Result;

use DateTimeImmutable;
use IEXExchanger\Shield\Modules\Checks\Decision;
use InvalidArgumentException;

/**
 * The enforceable part of a decision, independent of scoring and display.
 * Evaluate it against the clock at the last safe point before the local
 * transaction commits. A delayed worker can outlive a successful API call.
 *
 * @see \IEXExchanger\Shield\Modules\Checks\Assessment
 */
final readonly class Verdict
{
    /**
     * A rate limit states when the business operation can be reconsidered.
     * It is separate from a network retry or the response's remaining lifetime.
     *
     * @param Decision $decision Recommendation returned for the submitted step.
     * @param EnforcementMode $mode Effective mode matched to the project configuration.
     * @param DateTimeImmutable $evaluatedAt Server time when the assessment was made.
     * @param DateTimeImmutable $expiresAt Exclusive deadline for using this decision.
     * @param int|null $retryAfterSeconds Positive delay for a limit, absent otherwise.
     * @param 'defer'|'deny'|null $failurePolicy Optional instruction for unavailable protection.
     *
     * @throws InvalidArgumentException If the window or retry interval is inconsistent.
     */
    public function __construct(
        public Decision $decision,
        public EnforcementMode $mode,
        public DateTimeImmutable $evaluatedAt,
        public DateTimeImmutable $expiresAt,
        public ?int $retryAfterSeconds,
        public ?string $failurePolicy,
    ) {
        if ($expiresAt <= $evaluatedAt) {
            throw new InvalidArgumentException('invalid_decision_window');
        }

        if ($decision === Decision::Limit) {
            if ($retryAfterSeconds === null || $retryAfterSeconds < 1) {
                throw new InvalidArgumentException('invalid_limit_interval');
            }
        } elseif ($retryAfterSeconds !== null) {
            throw new InvalidArgumentException('unexpected_limit_interval');
        }
    }

    /**
     * Return whether Shield permits the site to proceed to its own checks.
     * At the exact expiration instant both modes stop. A current shadow
     * result leaves the decision to the application, including for a block.
     */
    public function permits(DateTimeImmutable $now): bool
    {
        if ($this->isExpired($now)) {
            return false;
        }

        return $this->mode === EnforcementMode::Shadow
            || $this->decision === Decision::Allow;
    }

    /**
     * Distinguish a stale receipt from a current denial. Expiration requires
     * a new assessment, whereas a denial should follow the stated decision.
     */
    public function isExpired(DateTimeImmutable $now): bool
    {
        return $now >= $this->expiresAt;
    }
}

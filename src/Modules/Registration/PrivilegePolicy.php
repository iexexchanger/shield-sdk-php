<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Registration;

use InvalidArgumentException;

/**
 * Route the first grant of one benefit using trusted site settings. The policy leaves
 * account creation, sign-in, other benefits and the Shield request schema unchanged.
 */
final readonly class PrivilegePolicy
{
    /**
     * Check the benefit against the registration vocabulary and validate the operational
     * queue identifier. Limit the review deadline to 30 seconds through one day and restrict
     * failure handling to retry or review.
     *
     * @throws InvalidArgumentException If the benefit, owner, duration or failure policy is invalid.
     */
    public function __construct(
        /**
         * Benefit whose first grant this workflow governs. The application can use a
         * different policy for another benefit linked to the same account.
         */
        public string $benefit,

        /**
         * Stable name of the operational queue responsible for manual review. Use this label
         * to route cases without storing a person's email address in the policy.
         */
        public string $owner = 'operations',

        /**
         * Maximum elapsed time in seconds before the request requires deadline review. The
         * boundary is inclusive, and even a prior manual approval cannot extend it.
         */
        public int $seconds = 3600,

        /**
         * Action to take when Shield is unavailable before the deadline. The retry setting
         * allows another attempt, while review sends the case to the designated owner.
         */
        public string $failure = 'retry',

        /**
         * Whether the assigned owner must review a request before the service check. A
         * completed review allows the check to proceed and does not itself grant the benefit.
         */
        public bool $manual = false,
    ) {
        if (! in_array($benefit, RegistrationContext::BENEFITS, true)
            || ! preg_match('/^[a-z][a-z0-9_-]{0,39}$/D', $owner)
            || $seconds < 30 || $seconds > 86400
            || ! in_array($failure, ['review', 'retry'], true)) {
            throw new InvalidArgumentException('invalid_privilege_policy');
        }
    }

    /**
     * Evaluate elapsed seconds first, then any manual review requirement, then service
     * availability. An elapsed deadline returns the case to review even after an earlier
     * approval. A check result directs the caller to obtain a fresh Shield decision before
     * granting the benefit.
     *
     * @return 'deadline_review'|'owner_required'|'failure_review'|'retry'|'check'
     *
     * @throws InvalidArgumentException If elapsed time is negative.
     */
    public function route(int $elapsed, bool $reviewed, bool $unavailable): string
    {
        if ($elapsed < 0) {
            throw new InvalidArgumentException('invalid_privilege_elapsed');
        }

        if ($elapsed >= $this->seconds) {
            return 'deadline_review';
        }

        if ($this->manual && ! $reviewed) {
            return 'owner_required';
        }

        if ($unavailable) {
            return $this->failure === 'review' ? 'failure_review' : 'retry';
        }

        return 'check';
    }
}

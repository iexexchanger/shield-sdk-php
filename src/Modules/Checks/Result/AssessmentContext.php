<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks\Result;

/**
 * Identifies the application operation behind a decision.
 *
 * One attempt may have several steps and assessment IDs. Correlate a later
 * event with the original flow and attempt before applying the outcome.
 *
 * @see \IEXExchanger\Shield\Modules\Checks\Assessment
 */
final readonly class AssessmentContext
{
    /**
     * Capture only identifiers that were checked against the submitted request.
     * The route describes the integration point and is optional for direct
     * assessments that did not declare an action profile.
     *
     * @param string $attemptId Stable application ID shared across steps.
     * @param string $flowId Business workflow that owns the attempt.
     * @param string $action Protected operation, for example exchange.create.
     * @param string $channel Origin such as web, API or mobile.
     * @param string $step Initial evaluation or a follow-up after verification.
     * @param int $policyVersion Project revision that evaluated the request.
     * @param string $sdkVersion Producer version carried by the submitted operation.
     * @param string|null $routeCode Integration route when declared by the producer.
     * @param int|null $schemaVersion Revision of that route's event contract.
     * @param string|null $intentGroup Opaque correlation reference for related orders.
     */
    public function __construct(
        public string $attemptId,
        public string $flowId,
        public string $action,
        public string $channel,
        public string $step,
        public int $policyVersion,
        public string $sdkVersion,
        public ?string $routeCode,
        public ?int $schemaVersion,
        public ?string $intentGroup,
    ) {
    }

    /**
     * A reservation can only consume the assessment issued for its own
     * quote. Compare all three fields before evaluating the verdict or
     * changing balances in the local transaction.
     */
    public function matches(string $action, string $attemptId, string $flowId): bool
    {
        return $this->action === $action
            && $this->attemptId === $attemptId
            && $this->flowId === $flowId;
    }
}

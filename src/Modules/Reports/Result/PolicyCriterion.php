<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports\Result;

use DateTimeImmutable;
use SensitiveParameter;

/**
 * Describe a published policy rule as it appeared in the catalog. Rules expose the selected
 * action, input requirements and the effect of any active exception.
 */
final readonly class PolicyCriterion
{
    /**
     * Preserve the configured threshold and its unit alongside the proposed effect. Timing
     * fields are optional because some signals are evaluated without a rolling window.
     *
     * @param list<string> $requires
     */
    private function __construct(
        /**
         * Application action governed by this rule. The same signal can have different
         * effects on registration, mail delivery and exchange creation.
         */
        public string $action,

        /**
         * Stable identifier of the measurement used by the rule. It ties a criterion to the
         * evidence recorded for an individual assessment.
         */
        public string $signal,

        /**
         * Classification assigned to this signal in the published scale. Several distinct
         * signals can contribute to the same category.
         */
        public string $category,

        /**
         * Unit used by the threshold, such as a count or indicator. Interpret the threshold
         * in this unit when explaining a match.
         */
        public string $unit,

        /**
         * Configured response to a matching observation. A single rule's effect does not
         * establish the final decision for an attempt.
         */
        public string $effect,

        /**
         * Names of inputs that support the measurement. An empty list means the catalog
         * specifies no additional inputs for this criterion.
         */
        public array $requires,

        /**
         * Whether the published policy enables this rule. Check the exception flag
         * independently before describing it as active.
         */
        public bool $enabled,

        /**
         * Whether the catalog reports an exception for this criterion. The optional
         * deadline describes when a temporary exception ends.
         */
        public bool $excepted,

        /**
         * Configured comparison value expressed in the rule's unit. It is independent of
         * the number of points contributed by a match.
         */
        public int $threshold,

        /**
         * Risk points configured for a match. The assessment's recorded evidence determines
         * whether these points actually contributed to the score.
         */
        public int $points,

        /**
         * Policy response to an unavailable signal. Null means the catalog provided no
         * separate effect for an unknown measurement.
         */
        public ?string $unknownEffect,

        /**
         * Duration of a temporary pause in seconds. Null indicates that this criterion has
         * no published pause duration.
         */
        public ?int $pauseSeconds,

        /**
         * Length of the measurement interval in seconds. A null value leaves the rolling
         * window unspecified for this criterion.
         */
        public ?int $windowSeconds,

        /**
         * Absolute expiry of the reported exception. Null means no deadline was supplied,
         * so consult the exception flag for its current state.
         */
        public ?DateTimeImmutable $exceptionUntil,
    ) {
    }

    /**
     * Read each criterion independently of its current enabled state. A disabled or
     * excepted rule can still describe the settings that an operator will review.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            action: $data['action'],
            signal: $data['signal'],
            category: $data['category'],
            unit: $data['unit'],
            effect: $data['effect'],
            requires: $data['requires'],
            enabled: $data['enabled'],
            excepted: $data['excepted'],
            threshold: $data['threshold'],
            points: $data['points'],
            unknownEffect: $data['unknown_effect'] ?? null,
            pauseSeconds: $data['pause_seconds'] ?? null,
            windowSeconds: $data['window_seconds'] ?? null,
            exceptionUntil: isset($data['exception_until']) ? new DateTimeImmutable($data['exception_until']) : null,
        );
    }
}

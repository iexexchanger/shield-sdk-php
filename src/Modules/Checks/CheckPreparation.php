<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Core\Protocol\CommandSchema;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\ShieldException;
use InvalidArgumentException;
use SensitiveParameter;

/**
 * Prepare and inspect assessment data in the application process.
 * Both connected and local checks use this trait so that a queued
 * assessment follows the same field rules as one sent immediately.
 */
trait CheckPreparation
{
    private readonly string $screeningLanguage;

    /**
     * Build a complete request for later dispatch from an email address, a visitor IP or
     * both. The default action is auth.register. Set action to exchange.create in the
     * context for an order. Save the returned document with its operation key and reuse both
     * with assess() after a restart. Preparing the same signals again can produce a new
     * attempt and timestamp.
     *
     * @param string|array<string, mixed>|null $email A mailbox or mail features.
     * @param string|array<string, mixed>|null $ip A visitor IP or network features.
     * @param array<string, mixed> $context Optional assessment fields.
     *
     * @return array{attempt_id: string, ...<string, mixed>}
     *
     * @throws ShieldException If local validation rejects the input.
     */
    public function prepareScreen(
        #[SensitiveParameter]
        string|array|null $email = null,
        #[SensitiveParameter]
        string|array|null $ip = null,
        #[SensitiveParameter]
        array $context = [],
    ): array {
        return Screening::prepare($email, $ip, $context, $this->screeningLanguage);
    }

    /**
     * Check whether the supplied fields can form part of an assessment. Supplying an action
     * also enables its subject and step checks. A partial signal group can pass this local
     * check before the application chooses an action or obtains a decision.
     *
     * @param array<string, mixed> $input Server-prepared fields.
     */
    public function accepts(#[SensitiveParameter] array $input): bool
    {
        return CommandSchema::accepts(Operation::Assess, $input);
    }

    /**
     * Look up the protocol label for a measured score from 0 to 100. Check the assessment
     * status first because replacing an absent score with zero would classify an unmeasured
     * attempt in the lowest band.
     *
     * @throws InvalidArgumentException When the score falls outside 0 through 100.
     */
    public function band(int $score): string
    {
        return RiskBands::band($score);
    }
}

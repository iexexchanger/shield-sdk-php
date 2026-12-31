<?php

declare(strict_types=1);

use IEXExchanger\Shield\Core\Protocol\CommandReceipt;
use IEXExchanger\Shield\Core\Protocol\CommandSchema;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Modules\Checks\Decision;
use IEXExchanger\Shield\Modules\Checks\EvidenceValidator;
use IEXExchanger\Shield\Modules\Checks\ModelEvidence;
use IEXExchanger\Shield\Modules\Checks\Result\EnforcementMode;
use IEXExchanger\Shield\Modules\Checks\Result\Verdict;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Exercise the contract boundaries independently of HTTP decoding. These
 * cases use PHP values so incorrect collection shapes cannot be hidden by
 * the normalization performed by a JSON encoder or a test transport.
 */
final class AssessmentTest extends TestCase
{
    /**
     * A quote can be evaluated before the unpaid count becomes available.
     * Without a visitor signal, a full assessment needs either the actual
     * count or an explicit statement that the caller could not obtain it.
     */
    public function testExchangeSignalsAndCounterAreIndependent(): void
    {
        $base = ['action' => 'exchange.create'];
        $zero = ['active_unpaid_count' => 0];
        $unknown = ['unpaid_unavailable' => true];
        $quote = ['operation_ref' => 'quote'];
        $mail = ['email' => ['domain' => 'unit.example', 'address_ref' => 'recipient']];
        $network = ['network' => ['ip_ref' => str_repeat('a', 64)]];

        foreach ([[], $mail, $network, $mail + $network] as $signals) {
            $input = $base + $signals;
            self::assertSame($signals !== [], CommandSchema::accepts(Operation::Assess, $input));
            self::assertSame($signals !== [], CommandSchema::accepts(Operation::Assess, $input + ['exchange' => $quote]));
            self::assertTrue(CommandSchema::accepts(Operation::Assess, $input + ['exchange' => $zero]));
            self::assertTrue(CommandSchema::accepts(Operation::Assess, $input + ['exchange' => $unknown]));
            self::assertFalse(CommandSchema::accepts(Operation::Assess, $input + ['exchange' => $zero + $unknown]));
        }

        self::assertFalse(CommandSchema::accepts(Operation::Assess, $base + ['exchange' => ['unpaid_unavailable' => false]]));
    }

    /**
     * IP-only signup cannot establish mailbox ownership for a subsequent
     * privilege. Validate sibling groups before accessing their contents,
     * including when a caller reordered the keys of a saved command.
     */
    public function testRegistrationChecksItsStageAndSiblingTypes(): void
    {
        $fixture = json_decode(file_get_contents(__DIR__.'/../fixtures/sdk/registration-contract.json'), true, flags: JSON_THROW_ON_ERROR);
        $signup = $fixture['signup'];
        unset($signup['email']);
        $signup['network'] = ['ip_ref' => str_repeat('a', 64)];

        self::assertTrue(CommandSchema::accepts(Operation::Assess, $signup));
        self::assertFalse(CommandSchema::accepts(Operation::Assess, $fixture['privilege'] + $signup));
        self::assertFalse(CommandSchema::accepts(Operation::Assess, [
            'registration' => $signup['registration'],
            'actor' => new stdClass(),
        ] + $signup));
    }

    /**
     * A standalone inspection can use just the domain. Fields that
     * report ownership or rotate a recipient belong only to assessments.
     * Neither endpoint can attach locally derived data to a raw address.
     */
    public function testInspectionFieldsFollowTheRoute(): void
    {
        $mail = ['domain' => 'unit.example', 'address_ref' => str_repeat('a', 64)];
        $old = ['previous_address_ref' => str_repeat('b', 64)];
        $raw = ['address' => 'reader@example.org'];
        self::assertTrue(CommandSchema::accepts(Operation::EmailCheck, ['email' => ['domain' => 'unit.example']]));

        foreach ([['verified' => false], $old] as $extra) {
            self::assertFalse(CommandSchema::accepts(Operation::EmailCheck, ['email' => $mail + $extra]));
            self::assertTrue(CommandSchema::accepts(Operation::Assess, ['action' => 'auth.register', 'email' => $mail + $extra]));
        }

        foreach ([$mail, $old, ['generated_name_signal' => 'high'], ['name_pattern' => 'mp2_'.str_repeat('a', 32)]] as $extra) {
            self::assertFalse(CommandSchema::accepts(Operation::EmailCheck, ['email' => $raw + $extra]));
            self::assertFalse(CommandSchema::accepts(Operation::Assess, ['action' => 'auth.register', 'email' => $raw + $extra]));
        }

        self::assertFalse(CommandSchema::accepts(Operation::IPCheck, ['network' => ['ip' => '192.0.2.1/24']]));
        self::assertFalse(CommandSchema::accepts(Operation::IPCheck, ['network' => ['ip_ref' => str_repeat('a', 64)]]));
    }

    /**
     * Verification binds the confirmed mailbox to an earlier assessment.
     * Operator review uses a different proof and may follow IP-only signup.
     */
    public function testContinuationRequiresItsOwnEvidence(): void
    {
        $signup = ['action' => 'auth.register', 'network' => ['ip' => '192.0.2.1']];
        $previous = ['previous_assessment_id' => 'earlier'];
        $review = ['step' => 'after_review', 'approval_id' => 'approved'];
        $email = ['step' => 'after_email', 'email' => ['address' => 'reader@example.org', 'verified' => true]];

        self::assertFalse(CommandSchema::accepts(Operation::Assess, $signup + $previous));
        self::assertFalse(CommandSchema::accepts(Operation::Assess, $signup + $review));
        self::assertTrue(CommandSchema::accepts(Operation::Assess, $signup + $previous + $review));
        self::assertFalse(CommandSchema::accepts(Operation::Assess, $signup + $email));
        self::assertFalse(CommandSchema::accepts(Operation::Assess, $signup + $previous + ['step' => 'after_email']));
        self::assertTrue(CommandSchema::accepts(Operation::Assess, $signup + $previous + $email));
    }

    /**
     * Network observation metadata is meaningful only when the local
     * directory returned evidence. Opaque network references alone never
     * establish that a classification lookup actually ran.
     */
    public function testNetworkObservationRequiresMatchingProvenance(): void
    {
        $network = ['ip_ref' => str_repeat('a', 64)];
        $metadata = [
            'source' => 'local',
            'source_version' => 'snapshot_12',
            'observed_at' => '2026-12-31T06:18:18Z',
        ];

        self::assertTrue(CommandSchema::accepts(Operation::Assess, ['network' => $network]));
        self::assertFalse(CommandSchema::accepts(Operation::Assess, ['network' => $network + $metadata]));

        foreach ([['category' => 'hosting'], ['tor' => 'not_detected'], ['country_ref' => str_repeat('b', 64)]] as $result) {
            $observation = $network + $result;

            self::assertTrue(CommandSchema::accepts(Operation::Assess, ['network' => $observation + $metadata]));
            self::assertFalse(CommandSchema::accepts(Operation::Assess, ['network' => $observation]));
            self::assertFalse(CommandSchema::accepts(Operation::Assess, [
                'network' => ['source_version' => 'snapshot.12'] + $observation + $metadata,
            ]));
        }
    }

    /**
     * Email model revisions use the mail observation identifier grammar.
     * A generic check can carry an ordinary dotted version, while the mail
     * observation embedded in either kind of receipt must use a valid ID.
     */
    public function testMailVersionIsValidatedOnInspectionsAndAssessments(): void
    {
        $receipt = [
            'language' => 'en',
            'policy_version' => 1,
            'check_id' => 'mail_one',
            'checked_at' => '2026-12-31T06:18:18.16244Z',
            'message' => 'Checked',
            'checks' => [[
                'id' => 'email',
                'reason' => 'NAME_LOW',
                'status' => 'passed',
                'effect' => 'none',
                'message' => 'Checked',
                'source_version' => '3.4',
            ]],
            'mail_evidence' => [[
                'category' => 'generation',
                'reason' => 'NAME_LOW',
                'status' => 'passed',
                'source' => 'local_heuristic',
                'source_version' => 'random-email-v3-4',
                'observed_at' => '2026-12-31T06:18:18.16244Z',
            ]],
        ];

        self::assertTrue(EvidenceValidator::accepts($receipt));
        self::assertTrue(CommandReceipt::accepts(Operation::EmailCheck, $receipt, 'en', 1));

        foreach (['random-email-v3.4', '', str_repeat('x', 81)] as $invalid) {
            $receipt['mail_evidence'][0]['source_version'] = $invalid;
            self::assertFalse(EvidenceValidator::accepts($receipt));
            self::assertFalse(CommandReceipt::accepts(Operation::EmailCheck, $receipt, 'en', 1));
        }
    }

    /**
     * An active block only passes in shadow mode. Expiration closes
     * both modes at the exact deadline, including an explicit allow.
     */
    public function testVerdictRechecksEveryDecisionAtCommit(): void
    {
        $issued = new DateTimeImmutable('2026-01-01T00:00:00Z');
        $expires = $issued->modify('+1 minute');

        foreach (EnforcementMode::cases() as $mode) {
            foreach (Decision::cases() as $decision) {
                $delay = $decision === Decision::Limit ? 30 : null;
                $verdict = new Verdict($decision, $mode, $issued, $expires, $delay, null);

                self::assertSame($delay, $verdict->retryAfterSeconds);
                self::assertSame(
                    $mode === EnforcementMode::Shadow || $decision === Decision::Allow,
                    $verdict->permits($expires->modify('-1 microsecond')),
                );
                self::assertFalse($verdict->permits($expires));
                self::assertTrue($verdict->isExpired($expires));
            }
        }
    }

    /**
     * A manual test double cannot use a missing business delay to
     * represent an immediately retryable rate limit.
     */
    public function testLimitRequiresPositiveDelay(): void
    {
        $issued = new DateTimeImmutable();
        $this->expectException(InvalidArgumentException::class);
        new Verdict(Decision::Limit, EnforcementMode::Enforce, $issued, $issued->modify('+1 minute'), null, null);
    }

    /**
     * Select invalid wire representations that a loose foreach or an
     * implicit conversion might accept as an empty collection.
     *
     * @return iterable<string, array{string, mixed}>
     */
    public static function malformedLists(): iterable
    {
        foreach (['campaign_reasons', 'campaign_messages', 'reason_messages', 'missing_signals', 'network_evidence'] as $field) {
            yield $field.' as null' => [$field, null];
            yield $field.' as a scalar' => [$field, 'not-a-list'];
            yield $field.' with gaps' => [$field, [1 => 'CODE']];
            yield $field.' as a map' => [$field, ['code' => 'CODE']];
            yield $field.' with a boolean' => [$field, [false]];
        }
    }

    /**
     * Preserve an explicitly empty list while rejecting invalid values.
     * A missing observation is different from a broken evidence record.
     */
    #[DataProvider('malformedLists')]
    public function testInvalidEvidenceCannotPassAsEmpty(string $field, mixed $value): void
    {
        self::assertTrue(EvidenceValidator::accepts([$field => []]));
        self::assertFalse(EvidenceValidator::accepts([$field => $value]));
    }

    /**
     * Distinguish a measured probability of zero from a model that could
     * not run. The server may supply only one of these results per attempt.
     */
    public function testPredictionAndAbstentionAreMutuallyExclusive(): void
    {
        $model = [
            'version' => 'model-1',
            'mode' => 'shadow',
            'applied' => false,
            'probability' => 0,
        ];

        self::assertTrue(ModelEvidence::accepts(['model' => $model]));
        self::assertTrue(ModelEvidence::accepts(['model_abstention' => 'new_channel']));
        self::assertFalse(ModelEvidence::accepts(['model' => $model, 'model_abstention' => 'new_channel']));

        foreach (['0', false, null, -0.01, 1.01, INF, NAN] as $value) {
            $model['probability'] = $value;
            self::assertFalse(ModelEvidence::accepts(['model' => $model]));
        }
    }

    /**
     * A model may produce a shadow prediction on an enforcing project.
     * Applying the result requires explicit enforcement at both levels.
     */
    public function testOnlyCanaryPredictionsCanAffectAnEnforcedDecision(): void
    {
        $canary = [
            'version' => 'model-1',
            'mode' => 'canary',
            'applied' => true,
            'probability' => 0.95,
            'rule_decision' => 'allow',
        ];
        $shadow = ['mode' => 'shadow'] + $canary;

        self::assertTrue(ModelEvidence::accepts(['mode' => 'enforce', 'model' => $canary]));
        self::assertFalse(ModelEvidence::accepts(['mode' => 'shadow', 'model' => $canary]));
        self::assertFalse(ModelEvidence::accepts(['mode' => 'enforce', 'model' => $shadow]));
        self::assertFalse(ModelEvidence::accepts(['model' => $canary]));
        self::assertTrue(ModelEvidence::accepts(['mode' => 'enforce', 'model' => ['applied' => false] + $shadow]));
    }

    /**
     * A personal mailbox address must stay outside the network group.
     * Supplying raw and pseudonymous peer identities together is ambiguous.
     */
    public function testSignalGroupsCannotBeMixed(): void
    {
        $network = ['ip' => '192.0.2.1'];

        self::assertTrue(CommandSchema::accepts(Operation::IPCheck, ['network' => $network]));
        self::assertFalse(CommandSchema::accepts(Operation::IPCheck, ['network' => $network + ['address' => 'a@example.test']]));
        self::assertFalse(CommandSchema::accepts(Operation::IPCheck, ['network' => $network + ['ip_ref' => str_repeat('a', 64)]]));
    }
}

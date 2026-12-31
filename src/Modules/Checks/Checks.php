<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Core\Protocol\Dispatcher;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Modules\Checks\Result\Inspection;
use IEXExchanger\Shield\ShieldException;
use SensitiveParameter;

/**
 * Request a decision for one application action or inspect mail and network signals
 * independently. Use the assessment methods when a worker needs to verify the attempt,
 * operating mode and expiry before acting.
 */
final readonly class Checks
{
    use CheckPreparation;

    /**
     * Bind all four operations to the connection's dispatcher. Copy its default language
     * into the local preparation path so errors raised before dispatch use the same language
     * as response errors.
     *
     * @internal
     */
    public function __construct(private Dispatcher $dispatcher)
    {
        $this->screeningLanguage = $dispatcher->language();
    }

    /**
     * Assess a registration with just an email address, just an IP address or both. Supply
     * action exchange.create in the context to check an order with the same inputs. Strings
     * send raw values and require the corresponding permissions. Local feature arrays keep
     * the addresses on the server. The attempt ID doubles as the operation key when the
     * caller omits the key.
     *
     * @param string|array<string, mixed>|null $email A mailbox or mail features.
     * @param string|array<string, mixed>|null $ip A visitor IP or network features.
     * @param array<string, mixed> $context Optional assessment fields such as action or actor.
     *
     * @throws ShieldException If the signals, transport or assessment are invalid.
     */
    public function screen(
        #[SensitiveParameter]
        string|array|null $email = null,
        #[SensitiveParameter]
        string|array|null $ip = null,
        #[SensitiveParameter]
        array $context = [],
        ?string $key = null,
        ?string $language = null,
    ): Assessment {
        $input = Screening::prepare($email, $ip, $context, $this->dispatcher->language($language));

        return $this->assess($input, $key ?? $input['attempt_id'], $language);
    }

    /**
     * Submit one prepared step and verify the returned decision against its request. Store
     * the payload and operation key before dispatch. If a timeout leaves delivery uncertain,
     * retry the saved step with the same key so the service can recognize the attempt.
     *
     * @param array<string,mixed> $input Operation fields in the Shield assessment schema.
     *
     * @throws ShieldException On transport failure, expiry or a mismatched decision.
     */
    public function assess(
        #[SensitiveParameter]
        array $input,
        string $key,
        ?string $language = null,
    ): Assessment {
        return $this->dispatcher->send(Operation::Assess, $input, $key, $language);
    }

    /**
     * Inspect a domain or the signals returned by mail->features(). If the caller supplies
     * an address field, the request sends the raw mailbox and requires the corresponding
     * permission. Use a full assessment to associate an ownership check or address change
     * with a specific attempt.
     *
     * @param array<string,mixed> $email Domain, derived mail signals or an authorized raw address.
     *
     * @return Inspection Mailbox checks and any reported alias or domain observations.
     *
     * @throws ShieldException If transmission or receipt validation fails.
     */
    public function email(#[SensitiveParameter] array $email, string $key, ?string $language = null): Inspection
    {
        $receipt = $this->dispatcher->send(
            Operation::EmailCheck,
            ['email' => $email],
            $key,
            $language,
        );

        return EvidenceDecoder::inspection($receipt);
    }

    /**
     * Inspect one raw visitor IP after resolving the trusted proxy chain on the server. This
     * endpoint reports signal checks for the supplied address. Use a full assessment to
     * submit local references or bind the result to a particular action.
     *
     * @return Inspection Network checks and the time of the lookup.
     *
     * @throws ShieldException If transmission or receipt validation fails.
     */
    public function ip(#[SensitiveParameter] string $ip, string $key, ?string $language = null): Inspection
    {
        $receipt = $this->dispatcher->send(
            Operation::IPCheck,
            ['network' => ['ip' => $ip]],
            $key,
            $language,
        );

        return EvidenceDecoder::inspection($receipt);
    }
}

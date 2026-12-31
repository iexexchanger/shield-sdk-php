<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Mail;

use DateTimeImmutable;
use IEXExchanger\Shield\Core\Validation\Fields;
use InvalidArgumentException;
use LogicException;
use PDO;
use RuntimeException;

/**
 * Bind one send and an optional confirmation to the recipient, purpose and
 * server-selected subject. Obtain the subject from an active session or account record
 * before processing any data supplied by a link.
 *
 * @phpstan-import-type PermitFields from MailPermitContext
 */
final readonly class MailPermit
{
    /**
     * Only these purposes allow a recipient to confirm an action. The same rule
     * governs both disclosure of the confirmation code and its later consumption.
     */
    private const array CONFIRMABLE = ['register', 'exchange', 'reset', 'change', 'restore'];

    /**
     * Message reference shared by queue admission, provider acknowledgement
     * and complaint handling. Keep it with the outgoing message in local storage.
     */
    public string $message;

    /**
     * Validated recipient, operation and delivery constraints captured at creation.
     * All database operations on this permit use the same immutable context.
     */
    private MailPermitContext $context;

    /**
     * Private code bound to the original message. The queue stores its digest,
     * and only a sender handling a confirmable purpose may request the code itself.
     */
    private string $confirmationCode;

    /**
     * Freeze the application-supplied context and derive the message reference
     * before any database work. Use a separate derivation for confirmation so
     * knowledge of the message identifier alone cannot establish ownership.
     *
     * @param PermitFields $context
     *
     * @throws InvalidArgumentException If the message context or signing secret is invalid.
     */
    public function __construct(
        array $context,
        #[\SensitiveParameter]
        string $secret,
    ) {
        if (strlen($secret) < 32) {
            throw new InvalidArgumentException('invalid_mail_context');
        }

        $this->context = MailPermitContext::fromArray($context);
        $this->message = $this->context->messageReference($secret);
        $this->confirmationCode = hash_hmac('sha256', "mail-accept-v1\0".$this->message, $secret);
    }

    /**
     * Provide a confirmation code to the sender only for a confirmable purpose. A payment
     * notification cannot authorize an account or mailbox change.
     *
     * @throws LogicException If the mail purpose does not support confirmation.
     */
    public function proof(): string
    {
        if (!in_array($this->context->purpose, self::CONFIRMABLE, true)) {
            throw new LogicException('mail_not_confirmable');
        }

        return $this->confirmationCode;
    }

    /**
     * Reserve public sending capacity inside the calling transaction. Create the
     * application's queue record only on an enqueue result, leaving service budgets
     * available for trusted notifications.
     */
    public function offer(PDO $tx): string
    {
        return $this->enqueue($tx, MailPermitContext::PUBLIC_PURPOSES);
    }

    /**
     * Reserve service capacity only after verifying a payment event, an internal security
     * notice or the mailbox owner's explicit request to restore consent.
     */
    public function offerService(PDO $tx): string
    {
        return $this->enqueue($tx, MailPermitContext::SERVICE_PURPOSES);
    }

    /**
     * Charge the budget and register the send in the same transaction as the caller's queue
     * record. Keep the confirmation code and derivation secret out of storage.
     *
     * @param list<string> $permitted
     */
    private function enqueue(PDO $tx, array $permitted): string
    {
        if (!in_array($this->context->purpose, $permitted, true)) {
            throw new LogicException('mail_route_mismatch');
        }

        return self::scalar($tx, 'SELECT shield_client.offer_mail(?,?,?,?,?,?,?)', [
            $this->context->project,
            $this->context->recipient,
            $this->context->purpose,
            $this->context->operation,
            $this->message,
            hash('sha256', $this->confirmationCode),
            $this->context->validUntil,
        ]);
    }

    /**
     * Record acceptance by the mail system from the sending worker. Opening a link or
     * loading a tracking resource provides no evidence that the provider accepted a send.
     */
    public function sent(PDO $tx): string
    {
        return self::scalar($tx, 'SELECT shield_client.sent_mail(?,?)', [
            $this->context->project, $this->message,
        ]);
    }

    /**
     * Require explicit user action through POST and a server-verified CSRF check. Consume a
     * valid proof and change the account in the same transaction. Opening a link must leave
     * both records unchanged.
     */
    public function confirm(
        PDO $tx,
        #[\SensitiveParameter]
        string $proof,
        string $method,
        mixed $explicit,
        mixed $csrf,
    ): bool {
        if (
            $method !== 'POST'
            || $explicit !== true
            || $csrf !== true
            || !in_array($this->context->purpose, self::CONFIRMABLE, true)
            || !hash_equals($this->confirmationCode, $proof)
        ) {
            return false;
        }

        return self::scalar($tx, 'SELECT shield_client.consume_mail(?,?,?)', [
            $this->context->project, $this->message, hash('sha256', $proof),
        ]) === 'confirmed';
    }

    /**
     * Validate the project and message identifiers and preserve the event's offset and
     * fractional seconds when calling the pause procedure. The caller authenticates the
     * source and owns the transaction that records the complaint.
     */
    public static function pauseAfterTrustedComplaint(
        PDO $tx,
        string $project,
        string $message,
        DateTimeImmutable $occurred,
    ): string {
        if (!Fields::validId($project) || !Fields::validId($message)) {
            throw new InvalidArgumentException('invalid_mail_complaint');
        }

        return self::scalar($tx, 'SELECT shield_client.pause_mail(?,?,?)', [
            $project, $message, $occurred->format('Y-m-d\TH:i:s.uP'),
        ]);
    }

    /**
     * Run the storage operation inside the caller's transaction, including service events. A
     * missing procedure result must abort the transaction to avoid partially applied local
     * state.
     *
     * @param list<string|int> $arguments
     */
    private static function scalar(PDO $tx, string $sql, array $arguments): string
    {
        if (!$tx->inTransaction()) {
            throw new LogicException('mail_transaction_required');
        }

        $statement = $tx->prepare($sql);

        if (
            !$statement
            || !$statement->execute($arguments)
            || !is_string($result = $statement->fetchColumn())
        ) {
            throw new RuntimeException('mail_storage_failure');
        }

        return $result;
    }

    /**
     * Prevent a live confirmation code from entering a serialized job. Persist only the
     * context required to reconstruct the permit in the sending worker.
     *
     * @throws LogicException Always.
     */
    public function __serialize(): array
    {
        throw new LogicException('private_mail_permit');
    }

    /**
     * Reveal only the outgoing message identifier in diagnostic dumps. Keep the recipient,
     * subject and active confirmation code private.
     *
     * @return array{message:string}
     */
    public function __debugInfo(): array
    {
        return ['message' => $this->message];
    }
}

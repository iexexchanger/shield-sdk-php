<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Mail;

use DateTimeImmutable;
use IEXExchanger\Shield\Modules\Mail\Generated\MailProviders;
use InvalidArgumentException;
use PDO;

/**
 * Share the local mail workflow between connected workers and applications without an API
 * key. These methods derive recipient references, prepare jobs for public forms and record
 * delivery controls in the application's database.
 *
 * @phpstan-import-type MailboxFeatures from MailFeatures
 * @phpstan-import-type PermitFields from MailPermitContext
 */
trait LocalMailOperations
{
    /**
     * Return the provider rules bundled with the installed SDK. A missing
     * provider has no verified alias policy and must retain its original
     * address spelling for delivery.
     *
     * @return array<string, array{id: string, mode: string, canonical: string}> Alias rules keyed by domain.
     */
    public function providers(): array
    {
        return MailProviders::RULES;
    }

    /**
     * Build the mail signals for an assessment without sending the address to Shield. Use
     * the exact address reference for delivery and ownership checks. The family reference
     * groups provider aliases and cannot establish ownership. Disable SMTPUTF8 when the
     * sending system cannot handle international local parts.
     *
     * @return MailboxFeatures
     *
     * @throws InvalidArgumentException If the secret or address cannot be used.
     */
    public function features(
        #[\SensitiveParameter]
        string $address,
        #[\SensitiveParameter]
        string $salt,
        bool $smtpUtf8 = true,
    ): array {
        return MailFeatures::extract($address, $salt, $smtpUtf8);
    }

    /**
     * Look for four consecutive numeric suffixes on the same name and domain. Supply a
     * bounded set of recent addresses from one project. A positive result describes the set
     * as a whole and gives no verdict on any individual recipient.
     *
     * @param array<array-key, string> $addresses
     */
    public function sequentialSuffixes(#[\SensitiveParameter] array $addresses): bool
    {
        return MailFeatures::sequentialSuffixes($addresses);
    }

    /**
     * Return the public form response for the selected language without scheduling a
     * message. Use the same response when account lookup, eligibility checks or a queue
     * failure must remain private.
     *
     * @return array{status:string,message:string}
     */
    public function receipt(string $language = 'en'): array
    {
        return PublicMail::receipt($language);
    }

    /**
     * Prepare a public request and pass its references to the application's enqueue
     * callback. Assign the attempt and operation before looking up an account. Keep sending
     * and eligibility checks in the worker. If the callback fails, handle the exception
     * privately and return the same receipt to the visitor.
     *
     * @return array{status:string,message:string}
     */
    public function accept(
        #[\SensitiveParameter]
        string $address,
        #[\SensitiveParameter]
        string $salt,
        string $purpose,
        string $attempt,
        string $operation,
        callable $enqueue,
        string $language = 'en',
    ): array {
        return PublicMail::accept($address, $salt, $purpose, $attempt, $operation, $enqueue, $language);
    }

    /**
     * Convert a verified enhanced SMTP status code into the two fields used by an
     * email.bounced event. Supply only the code, such as 5.1.1, and keep the server
     * transcript and recipient details in the local delivery log.
     *
     * @return array{delivery_status:string,delivery_category:string}
     */
    public function bounce(#[\SensitiveParameter] string $status): array
    {
        return Delivery::bounce($status);
    }

    /**
     * Prepare the sender and template references for an email.sent event. Use stable
     * internal identifiers and an application secret separate from the API credential. Store
     * both references with the send so a retry preserves the original routing context.
     *
     * @return array{sender_ref:string,template_ref:string}
     */
    public function deliveryReferences(
        #[\SensitiveParameter]
        string $secret,
        string $project,
        #[\SensitiveParameter]
        string $sender,
        string $template,
    ): array {
        return Delivery::deliveryReferences($secret, $project, $sender, $template);
    }

    /**
     * Bind a send to a recipient reference, a server-selected subject and a purpose. Save
     * the original operation and absolute Unix expiry before queueing. Use a dedicated
     * secret so a worker can recreate the permit without storing the confirmation code.
     *
     * @param PermitFields $context
     *
     * @throws InvalidArgumentException If the supplied message context is invalid.
     */
    public function permit(
        array $context,
        #[\SensitiveParameter]
        string $secret,
    ): MailPermit {
        return new MailPermit($context, $secret);
    }

    /**
     * Match a verified complaint to the original outgoing message before requesting a pause.
     * Supply the time the complaint occurred, even if the webhook arrived later. Record the
     * pause and the processed complaint in the same transaction.
     */
    public function pauseAfterTrustedComplaint(
        PDO $tx,
        string $project,
        string $message,
        DateTimeImmutable $occurred,
    ): string {
        return MailPermit::pauseAfterTrustedComplaint($tx, $project, $message, $occurred);
    }
}

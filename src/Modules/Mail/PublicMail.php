<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Mail;

use IEXExchanger\Shield\Core\Validation\Fields;
use InvalidArgumentException;

/**
 * Schedule one public mail request after local feature extraction. Delegate account
 * discovery, remote checks and sending to a worker after the response. The enqueue
 * callback must perform only the local queue write.
 *
 * @internal
 */
final class PublicMail
{
    /**
     * Select the Russian message for ru and the English message
     * otherwise. Both paths return the same accepted status and omit
     * queue identifiers, account existence and delivery state.
     *
     * @return array{status:string,message:string}
     */
    public static function receipt(string $language = 'en'): array
    {
        $message = $language === 'ru'
            ? 'Если отправка доступна, письмо придёт на указанный адрес.'
            : 'If sending is available, you will receive an email at the address you provided.';

        return ['status' => 'accepted', 'message' => $message];
    }

    /**
     * Restrict the public path to supported purposes and validate the caller's attempt and
     * operation identifiers before extracting features. Hand the callback a single job
     * containing the domain and references. Callback exceptions propagate so the application
     * can handle queue failures privately.
     *
     * @return array{status:string,message:string}
     */
    public static function accept(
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
        if (
            !in_array($purpose, MailPermitContext::PUBLIC_PURPOSES, true)
            || !Fields::validId($attempt)
            || !Fields::validId($operation)
        ) {
            throw new InvalidArgumentException('invalid_mail_context');
        }
        /*
         * Compute references without any network access. Deferring the account lookup and
         * delivery also keeps their latency out of the public response.
         */
        $features = MailFeatures::extract($address, $salt);
        $job = [
            'attempt' => $attempt,
            'operation_ref' => $operation,
            'purpose' => $purpose,
            'address_ref' => $features['address_ref'],
            'domain' => $features['domain'],
            'family_version' => $features['family_version'],
            'family_v2_ref' => $features['family_v2_ref'],
        ];
        $enqueue($job);

        return self::receipt($language);
    }
}

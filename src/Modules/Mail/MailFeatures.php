<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Mail;

use InvalidArgumentException;

/**
 * Преобразует проверенный адрес в три передаваемых признака. Имя ящика
 * и секрет остаются в процессе вызывающего приложения.
 *
 * @internal
 */
final class MailFeatures
{
    /**
     * Сохраняет регистр и метки только при расчёте псевдонима получателя.
     * Сигнал генерации определяется по части имени до плюса.
     *
     * @return array{domain:string,address_ref:string,generated_name_signal:'low'|'high'|'unknown'}
     *
     * @throws InvalidArgumentException
     */
    public static function extract(
        #[\SensitiveParameter]
        string $address,
        #[\SensitiveParameter]
        string $salt,
        bool $smtpUtf8 = true,
    ): array {
        if (strlen($salt) < 32) {
            throw new InvalidArgumentException('invalid_mail_input');
        }

        $parts = MailAddress::parse($address, $smtpUtf8);
        $local = $parts->local;
        $domain = $parts->domain;
        $base = $parts->base;
        $relay = MailAddress::relay($domain);
        /*
         * Only the untagged name is scored. An international tag still requires
         * SMTPUTF8, but it does not change the evidence for an ASCII name.
         */
        $signal = match (true) {
            $relay => 'low',
            preg_match('/[^\x00-\x7f]/', $base) === 1 => 'unknown',
            NameSignal::generated($base) => 'high',
            default => 'low',
        };

        return [
            'domain' => $domain,
            'address_ref' => hash_hmac('sha256', $local.'@'.$domain, $salt),
            'generated_name_signal' => $signal,
        ];
    }
}

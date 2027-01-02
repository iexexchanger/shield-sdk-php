<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Mail;

use SensitiveParameter;

/** Преобразует почту в пригодные для передачи признаки без имени ящика. */
final readonly class Mail
{
    /**
     * Использует отдельный секрет проекта, полностью исключая адрес из результата.
     *
     * @return array{domain:string,address_ref:string,generated_name_signal:string}
     */
    public function features(#[SensitiveParameter] string $address, #[SensitiveParameter] string $secret, bool $smtpUtf8 = true): array
    {
        return MailFeatures::extract($address, $secret, $smtpUtf8);
    }
}

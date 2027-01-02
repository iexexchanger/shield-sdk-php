<?php

declare(strict_types=1);

namespace IEXExchanger\Shield;

use IEXExchanger\Shield\Modules\Mail\Mail;
use IEXExchanger\Shield\Modules\Network\Network;

/** Локальные признаки доступны без подключения и доступа к серверному ключу. */
final readonly class LocalShield
{
    public Mail $mail;

    public Network $network;

    /** Создаёт независимые инструменты без чтения переменных окружения. */
    public function __construct()
    {
        $this->mail = new Mail();
        $this->network = new Network();
    }
}

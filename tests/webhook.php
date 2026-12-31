<?php

declare(strict_types=1);

use IEXExchanger\Shield\Shield;

require dirname(__DIR__).'/vendor/autoload.php';

/*
 * Use only in-memory fixtures and a freshly generated secret. The callback must verify
 * the original bytes before accepting the event.
 */
$seen = [];
$accept = static function (string $id, array $payload) use (&$seen): bool {
    if (isset($seen[$id])) {
        return false;
    }
    $seen[$id] = $payload;

    return true;
};
$secret = bin2hex(random_bytes(32));
$id = 'ed1a0db4-94af-495d-b73e-ac6f054a7c59';
$body = '{"type":"subscription.verify","project_id":42,"schema":2,"challenge":"'.str_repeat('e', 32).'"}';
$now = (string) time();
$sign = static fn (string $timestamp, string $payload): string =>
    'sha256='.hash_hmac('sha256', $timestamp.'.'.$id.'.'.$payload, $secret);

foreach ([
    [$now, $body.' ', $sign($now, $body)],
    [$now, $body, 'sha256='.str_repeat('f', 64)],
    [(string) (time() - 306), $body, null],
    [(string) (time() + 306), $body, null],
    [$now, str_replace('42', '43', $body), null],
    [$now, str_replace('"schema":2', '"schema":1,"schema":2', $body), null],
] as [$time, $payload, $signature]) {
    try {
        Shield::local()->webhooks->receive($secret, 42, $id, $time, $signature ?? $sign($time, $payload), $payload, $accept);

        throw new RuntimeException('Принято недопустимое уведомление');
    } catch (UnexpectedValueException) {
        if ($seen !== []) {
            throw new RuntimeException('Ошибочная доставка заняла идентификатор');
        }
    }
}
$first = Shield::local()->webhooks->receive($secret, 42, $id, $now, $sign($now, $body), $body, $accept);
$repeat = Shield::local()->webhooks->receive($secret, 42, $id, $now, $sign($now, $body), $body, $accept);
if ($repeat !== null || Shield::local()->webhooks->confirmation($first) !== ['challenge' => str_repeat('e', 32), 'idempotent' => true]) {
    throw new RuntimeException('Повтор обработан дважды или нарушено подтверждение');
}

foreach ([
    ['project_id' => 0],
    ['project_id' => 9007199254740992],
    ['schema' => 1],
    ['challenge' => [$first['challenge']]],
] as $change) {
    try {
        Shield::local()->webhooks->confirmation($change + $first);

        throw new RuntimeException('Подтверждение повреждённого события');
    } catch (UnexpectedValueException $error) {
        if ($error->getMessage() !== 'invalid_webhook') {
            throw $error;
        }
    }
}
echo "PHP Webhook v2 OK\n";

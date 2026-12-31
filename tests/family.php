<?php

declare(strict_types=1);

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use IEXExchanger\Shield\Core\Protocol\CommandSchema;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Modules\Checks\MailEvidence;
use IEXExchanger\Shield\Modules\Mail\MailFeatures;
use IEXExchanger\Shield\Modules\Mail\PublicMail;
use IEXExchanger\Shield\Shield;
use IEXExchanger\Shield\ShieldException;

require_once __DIR__.'/../vendor/autoload.php';

/**
 * Exercise provider rules from the same fixtures in both SDKs. Normalization must not
 * merge unrelated addresses.
 */
$salt = str_repeat('a', 32);
$vectors = json_decode(
    file_get_contents(__DIR__.'/fixtures/api/mail-family-vectors.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);

foreach ($vectors as $index => ['address' => $address, 'base' => $base]) {
    $email = MailFeatures::extract($address, $salt);
    $expected = hash_hmac('sha256', "family-v2\0".$base, $salt);
    if ($email['family_v2_ref'] !== $expected || $email['family_version'] !== 'family-v2'
        || !CommandSchema::accepts(Operation::Assess, ['email' => $email])
        || !CommandSchema::accepts(Operation::EmailCheck, ['email' => $email])
        || str_contains(json_encode($email, JSON_THROW_ON_ERROR), '@')
        || MailFeatures::extract($address, str_repeat('b', 32))['family_v2_ref'] === $expected) {
        throw new LogicException('Неверная семья в примере '.$index);
    }
    if ($email['address_ref'] === $email['family_v2_ref'] || array_key_exists('family_ref', $email)) {
        throw new LogicException('Неверный профиль адреса '.$index);
    }
}

$address = 'A.b+shop@googlemail.com';
$email = MailFeatures::extract($address, $salt);
$invalid = [
    ['family_version' => 'family-v3'] + $email,
    ['family_v2_ref' => str_repeat('A', 64)] + $email,
    ['address' => $address] + $email,
];

foreach (['domain', 'address_ref', 'family_version', 'family_v2_ref'] as $field) {
    $invalid[] = array_diff_key($email, [$field => true]);
}

foreach ($invalid as $broken) {
    foreach ([Operation::Assess, Operation::EmailCheck] as $path) {
        if (CommandSchema::accepts($path, ['email' => $broken])) {
            throw new LogicException('Принята неполная пара ссылок');
        }
    }
}

$aliases = [
    'version' => 'family-v2',
    'variants_10m' => 2,
    'attempts_10m' => 3,
    'variants_24h' => 4,
    'status' => 'observed',
    'reason' => 'MAIL_ALIAS_SERIES',
];

foreach ([
    ['attempts_10m' => -1], ['variants_10m' => '2'], ['variants_24h' => 1.5],
    ['status' => 'unknown'], ['version' => 'family-v3'], ['reason' => 'unknown'], ['address' => $address],
] as $changes) {
    if (MailEvidence::accepts(['mail_aliases' => $changes + $aliases])) {
        throw new LogicException('Неверный отчёт об алиасах');
    }
}

/*
 * The first email inspection must carry both exact and family references.
 * Reject a mismatched contract or unknown alias status before using the report.
 */
$body = json_encode([
    'check_id' => 'id',
    'checked_at' => '2026-01-01T00:00:00Z',
    'policy_version' => 1,
    'message' => 'Done',
    'language' => 'en',
    'checks' => [['message' => 'Done', 'id' => 'test', 'status' => 'passed', 'reason' => 'ok', 'effect' => 'none']],
    'mail_aliases' => $aliases,
], JSON_THROW_ON_ERROR);
$history = [];
$handler = HandlerStack::create(new MockHandler([
    new Response(200, ['X-Shield-Contract' => '2.0'], $body),
    new Response(200, ['X-Shield-Contract' => '1.6'], $body),
    new Response(200, ['X-Shield-Contract' => '2.0'], str_replace('observed', 'unknown', $body)),
]));
$handler->push(Middleware::history($history));
$client = Shield::connect(
    apiKey: str_repeat('x', 48),
    baseUrl: 'https://api.example/s/'.str_repeat('f', 64),
    http: new GuzzleClient(['handler' => $handler]),
);
$result = $client->checks->email($client->mail->features($address, $salt), 'check_0');
$sent = json_decode((string)$history[0]['request']->getBody(), true, flags: JSON_THROW_ON_ERROR);
if ($sent['email'] !== $email || $result->mailAliases !== $aliases) {
    throw new LogicException('Не все признаки переданы в первом запросе');
}

foreach (['invalid_contract', 'invalid_report'] as $key) {
    try {
        $client->checks->email(['domain' => 'mail.example'], $key);

        throw new LogicException('Принят повреждённый ответ');
    } catch (ShieldException $exception) {
        if ($exception->getMessage() !== 'invalid_response') {
            throw $exception;
        }
    }
}
$receipt = PublicMail::accept(
    $address,
    $salt,
    'support',
    'mail',
    'ticket',
    static function (array $job) use ($email): void {
        if ($job['family_version'] !== 'family-v2' || $job['family_v2_ref'] !== $email['family_v2_ref']
            || str_contains(json_encode($job, JSON_THROW_ON_ERROR), '@')) {
            throw new LogicException('Неверный профиль очереди');
        }
    },
);
if ($receipt !== PublicMail::receipt()) {
    throw new LogicException('Группировка адресов изменила публичный ответ');
}

/*
 * The window describes aggregate signals only. Reject additional identifying
 * information from the original recipient.
 */
$window = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/alias-window-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);

foreach (['MAIL_ALIAS_DISTRIBUTED', 'MAIL_ALIAS_SLOW'] as $reason) {
    $payload = ['features' => $window, 'coverage' => 'exact', 'reason' => $reason] + $aliases;
    if (!MailEvidence::accepts(['mail_aliases' => $payload])) {
        throw new LogicException('Отвергнут прогноз серии');
    }

    foreach ([
        ['new_variants_10m' => -1],
        ['velocity_bp' => -10001],
        ['address' => $address],
        ['at' => 'today'],
    ] as $invalid) {
        $payload['features'] = $invalid + $window;
        if (MailEvidence::accepts(['mail_aliases' => $payload])) {
            throw new LogicException('Не проверен формат временного окна');
        }
    }
}

/*
 * The queue may acknowledge only a fresh policy assigned to its own node.
 * A replay with the wrong revision must leave the saved policy unconfirmed.
 */
$node = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/node-policy-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);
$policy = $node + ['expires_at' => gmdate('c', time() + 120)];
$ack = [
    'acknowledged' => true,
    'node_ref' => $node['node_ref'],
    'version' => $node['version'],
];
$handler = HandlerStack::create(new MockHandler(array_map(
    static fn (array $row): Response => new Response(
        200,
        ['X-Shield-Contract' => '2.0'],
        json_encode($row, JSON_THROW_ON_ERROR),
    ),
    [
        $policy,
        $ack,
        ['version' => 8] + $ack,
        ['node_ref' => 'other'] + $policy,
        ['expires_at' => gmdate('c', time() - 60)] + $policy,
    ],
)));
$client = Shield::connect(
    apiKey: str_repeat('x', 48),
    baseUrl: 'https://api.example/s/'.str_repeat('f', 64),
    http: new GuzzleClient(['handler' => $handler]),
);
$received = $client->mail->policy($node['node_ref'], 'get');
$client->mail->acknowledge($received, 'ack');
if ($received->activeFor('gmail.com') || !$received->activeFor('outlook.com')) {
    throw new LogicException('Выборочная пауза не применяется');
}

foreach (['ack', 'other', 'expired'] as $step) {
    try {
        if ($step === 'ack') {
            $client->mail->acknowledge($received, 'wrong');
        } else {
            $client->mail->policy($node['node_ref'], $step);
        }

        throw new LogicException('Принято неверное подтверждение узла');
    } catch (ShieldException $error) {
        if (!in_array($error->getMessage(), ['invalid_ack', 'invalid_response', 'expired'], true)) {
            throw $error;
        }
    }
}

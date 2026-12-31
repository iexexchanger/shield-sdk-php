<?php

declare(strict_types=1);

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use IEXExchanger\Shield\Shield;
use IEXExchanger\Shield\ShieldException;

require_once __DIR__.'/../vendor/autoload.php';

/**
 * Derive the retry identity from the exact snapshot. A second delivery must not
 * produce a distinct monitoring record.
 */
$snapshot = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/site-diagnostics-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);
$end = intdiv(time(), 3600) * 3600;
$snapshot['period_start'] = gmdate('Y-m-d\TH:i:s\Z', $end - 3600);
$snapshot['period_end'] = gmdate('Y-m-d\TH:i:s\Z', $end);
$sent = [];
$handler = HandlerStack::create(new MockHandler([
    new Response(202, ['X-Shield-Contract' => '2.0'], '{"accepted":true}'),
    new Response(202, ['X-Shield-Contract' => '2.0'], '{"accepted":true}'),
    new Response(202, ['X-Shield-Contract' => '2.0'], '{"accepted":true}'),
    new Response(202, ['X-Shield-Contract' => '2.0'], '{"accepted":true,"other":1}'),
    new Response(200, ['X-Shield-Contract' => '2.0'], '{"accepted":true}'),
]));
$handler->push(Middleware::history($sent));
$client = Shield::connect(
    apiKey: str_repeat('t', 48),
    baseUrl: 'https://api.example/s/'.str_repeat('f', 64),
    environment: 'test',
    domain: 'alpha.example',
    policyVersion: 1,
    language: 'ru',
    http: new GuzzleClient(['handler' => $handler]),
);

foreach ([
    ['address' => 'private@example.test'],
    ['routes' => [0 => ['flow_id' => 'hidden']]],
    ['routes' => [2 => ['attempts' => 9]]],
    ['routes' => [3 => ['action' => 'email.send']]],
    ['routes' => [1 => ['approved_imports' => -1]]],
    ['routes' => [1 => ['completed' => 100000001]]],
    ['mail' => ['missing' => 4]],
    ['mail' => ['delivered' => '2']],
    ['mail' => ['sender_dns' => 'unit.example']],
    ['period_start' => $snapshot['period_end']],
    [
        'period_start' => gmdate('Y-m-d\TH:i:s\Z', $end - 746 * 3600),
        'period_end' => gmdate('Y-m-d\TH:i:s\Z', $end - 745 * 3600),
    ],
    ['period_end' => gmdate('Y-m-d\TH:i:s\Z', $end + 3600)],
    ['period_end' => gmdate('Y-m-d\TH:i:s\Z', $end - 1)],
    ['period_start' => gmdate('Y-m-d\TH:i:s\Z', $end - 169 * 3600)],
] as $change) {
    try {
        $client->diagnostics->publish(array_replace_recursive($snapshot, $change));

        throw new LogicException('Принят некорректный отчёт');
    } catch (ShieldException $error) {
        if ($sent || $error->getMessage() !== 'invalid_payload') {
            throw new LogicException('Отчёт покинул процесс до проверки');
        }
    }
}
$client->diagnostics->publish($snapshot);
$client->diagnostics->publish($snapshot);
$client->diagnostics->publish(['inventory_complete' => false] + $snapshot);
$keys = array_map(static fn (array $item): string => $item['request']->getHeaderLine('Idempotency-Key'), $sent);
if ($keys[0] !== $keys[1] || $keys[1] === $keys[2] || !$keys[0]
    || $sent[0]['request']->getUri()->getPath() !== '/s/'.str_repeat('f', 64).'/v1/diagnostics'
    || json_decode((string) $sent[0]['request']->getBody(), true) != $snapshot) {
    throw new LogicException('Неверный повтор агрегатов');
}

for ($i = 0; $i < 2; $i++) {
    try {
        $client->diagnostics->publish($snapshot);

        throw new LogicException('Принята неверная квитанция диагностики');
    } catch (ShieldException $error) {
        if (!in_array($error->getMessage(), ['invalid_response', 'invalid_ack'], true)) {
            throw $error;
        }
    }
}

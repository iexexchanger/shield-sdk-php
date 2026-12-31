<?php

declare(strict_types=1);

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\FnStream;
use GuzzleHttp\Psr7\Response;
use GuzzleHttp\Psr7\Utils;
use IEXExchanger\Shield\Shield;
use IEXExchanger\Shield\ShieldException;

require_once __DIR__.'/../vendor/autoload.php';

/**
 * Use the shared endpoint matrix before sending any credentials. A valid host cannot
 * compensate for a malformed protected path.
 */
$cases = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/endpoint-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);
$route = $cases['route'];
$token = str_repeat('a', 48);
$endpoint = 'https://api.example/s/'.$route;

/**
 * A false receipt could discard an undelivered event. Include malformed headers and
 * successful responses from the wrong operation.
 */
$receipt = [
    'code' => 'event_accepted',
    'event_id' => 'demo',
    'language' => 'en',
    'message' => 'Done',
];
$valid = json_encode($receipt, JSON_THROW_ON_ERROR);
$invalidReplies = [
    new Response(202, [], $valid),
    new Response(202, ['X-Shield-Contract' => '1.6'], $valid),
    new Response(200, ['X-Shield-Contract' => '2.0', 'Content-Type' => 'application/json'], $valid),
    new Response(202, ['X-Shield-Contract' => '2.0', 'Content-Type' => 'text/html'], $valid),
    new Response(
        202,
        ['X-Shield-Contract' => '2.0', 'Content-Length' => (string) (strlen($valid) + 1)],
        $valid,
    ),
    new Response(202, ['X-Shield-Contract' => '2.0', 'Content-Length' => 'invalid'], $valid),
    new Response(
        202,
        ['X-Shield-Contract' => '2.0'],
        json_encode(['message' => 'Bearer '.$token] + $receipt, JSON_THROW_ON_ERROR),
    ),
    new Response(
        202,
        ['X-Shield-Contract' => '2.0'],
        json_encode(['message' => 'Error /s/'.$route] + $receipt, JSON_THROW_ON_ERROR),
    ),
];

foreach ($invalidReplies as $reply) {
    $stack = HandlerStack::create(new MockHandler([$reply]));
    $sdk = Shield::connect(
        apiKey: $token,
        baseUrl: $endpoint,
        maxRetries: 1,
        http: new GuzzleClient(['handler' => $stack]),
    );

    try {
        $sdk->events->send(['event_id' => 'demo'], 'operation_3');

        throw new RuntimeException('Недостоверное подтверждение принято');
    } catch (ShieldException $error) {
        if ($error->getMessage() !== 'invalid_response' || $error->retryable || !$error->uncertainCommit()
            || str_contains((string) $error, $token) || str_contains((string) $error, $route)) {
            throw new RuntimeException('Недопустимое описание ошибки подтверждения');
        }
    }
}

/**
 * Use the actual encoded byte count for UTF-8 text. Character count alone cannot
 * enforce the wire limit.
 */
$localized = json_encode(
    ['language' => 'ru', 'message' => 'Событие принято.'] + $receipt,
    JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE
);

foreach ([
    ['X-Shield-Contract' => '2.0', 'Content-Length' => (string) strlen($localized)],
    ['X-Shield-Contract' => '2.0', 'Content-Length' => '80', 'Content-Encoding' => 'gzip'],
] as $headers) {
    $headers['Content-Type'] = 'application/json; charset=utf-8';
    $stack = HandlerStack::create(new MockHandler([new Response(202, $headers, $localized)]));
    $sdk = Shield::connect(
        apiKey: $token,
        baseUrl: $endpoint,
        http: new GuzzleClient(['handler' => $stack]),
    );
    $accepted = $sdk->events->send(['event_id' => 'demo'], 'operation_ru', 'ru');
    if ($accepted->message !== 'Событие принято.') {
        throw new RuntimeException('Искажён корректный ответ на русском языке');
    }
}

$slow = HandlerStack::create(new MockHandler([static function () use ($endpoint): never {
    usleep(125000);

    throw new RuntimeException($endpoint);
}]));
$sdk = Shield::connect(
    apiKey: $token,
    baseUrl: $endpoint,
    maxRetries: 1,
    deadlineMs: 100,
    http: new GuzzleClient(['handler' => $slow]),
);

try {
    $sdk->events->send(['event_id' => 'demo'], 'operation_4');

    throw new RuntimeException('Пропущено превышение бюджета');
} catch (ShieldException $error) {
    if ($error->getMessage() !== 'deadline_exceeded') {
        throw new RuntimeException('Запоздалый сбой должен завершить бюджет запроса');
    }
}

/**
 * A custom transport may exceed the allowed deadline. Reject its result if the caller
 * can no longer safely apply it.
 */
$reads = 0;
$source = Utils::streamFor($valid);
$stream = FnStream::decorate($source, [
    'read' => static function (int $length) use ($source, &$reads): string {
        ++$reads;
        if ($reads === 1) {
            usleep(125000);

            return $source->read(3);
        }

        return $source->read($length);
    },
]);
$response = new Response(202, ['X-Shield-Contract' => '2.0'], $stream);
$handler = HandlerStack::create(new MockHandler([$response]));
$sdk = Shield::connect(
    apiKey: $token,
    baseUrl: $endpoint,
    deadlineMs: 100,
    http: new GuzzleClient(['handler' => $handler]),
);

try {
    $sdk->events->send(['event_id' => 'demo'], 'operation_5');

    throw new RuntimeException('Просроченный поток принят');
} catch (ShieldException $error) {
    if ($error->getMessage() !== 'deadline_exceeded' || $reads > 1) {
        throw new RuntimeException('Продолжено чтение потока после исчерпания бюджета');
    }
}

$invalid = array_merge($cases['invalid'], ['https://api.example/s/'.strtoupper($route)]);

foreach ($invalid as $template) {
    $base = str_replace('{route}', $route, $template);

    try {
        Shield::connect(
            apiKey: $token,
            baseUrl: $base,
        );

        throw new RuntimeException('SDK принял некорректный адрес');
    } catch (ShieldException $error) {
        if ($error->getMessage() !== 'invalid_configuration' || str_contains(var_export($error, true), $route)) {
            throw new RuntimeException('Ошибка настройки раскрывает адрес');
        }
    }
}

/**
 * Transport failures can embed the full URI. Check both the error chain and diagnostic
 * output for protected connection data.
 */
$stack = HandlerStack::create(new MockHandler([new RuntimeException($endpoint)]));
$failing = Shield::connect(
    apiKey: $token,
    baseUrl: $endpoint,
    http: new GuzzleClient(['handler' => $stack]),
);

try {
    $failing->events->send(['event_id' => 'demo'], 'operation_2');

    throw new RuntimeException('Пропущена ошибка транспорта');
} catch (ShieldException $error) {
    if ($error->getMessage() !== 'transport_failed' || $error->getPrevious() !== null
        || str_contains(var_export($error, true), $route)) {
        throw new RuntimeException('Исключение транспорта раскрывает сведения о подключении');
    }
}

foreach ($cases['valid'] as $template) {
    $base = str_replace('{route}', $route, $template);
    $history = [];
    $handler = HandlerStack::create(new MockHandler([
        new Response(307, ['Location' => 'https://other.example/'], '{"message":"'.$route.'"}'),
    ]));
    $handler->push(Middleware::history($history));
    $sdk = Shield::connect(
        apiKey: $token,
        baseUrl: $base,
        maxRetries: 2,
        http: new GuzzleClient(['handler' => $handler]),
    );
    if (str_contains(
        var_export(
            Shield::connect(apiKey: $token, baseUrl: $base),
            true,
        ),
        $route,
    )) {
        throw new RuntimeException('Отладочный вывод раскрывает адрес');
    }

    try {
        $sdk->events->send(['event_id' => 'demo'], 'operation_1');

        throw new RuntimeException('Клиент принял перенаправление');
    } catch (ShieldException $error) {
        if ($error->status !== 307 || str_contains((string) $error, $route)
            || str_contains($error->userMessage, $route) || count($history) !== 1
            || (string) $history[0]['request']->getUri() !== $base.'/v1/events'
            || $history[0]['options']['allow_redirects'] !== false) {
            throw new RuntimeException('Маршрут изменён или раскрыт при перенаправлении');
        }
    }
}

<?php

declare(strict_types=1);

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use IEXExchanger\Shield\Core\Protocol\CommandSchema;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Modules\Checks\Assessment;
use IEXExchanger\Shield\Modules\Checks\EvidenceValidator;
use IEXExchanger\Shield\Modules\Checks\RiskBands;
use IEXExchanger\Shield\Modules\Mail\MailFeatures;
use IEXExchanger\Shield\Modules\Mail\PublicMail;
use IEXExchanger\Shield\Modules\Network\NetworkFeatures;
use IEXExchanger\Shield\Shield;
use IEXExchanger\Shield\ShieldException;

require __DIR__.'/../vendor/autoload.php';
require_once __DIR__.'/Support/AssessmentResponse.php';

/**
 * Record every PSR request to compare the transmitted bytes. A retry must reuse the
 * original operation key and payload within the same total deadline.
 *
 * @param int $status Initial HTTP status supplied by the mock handler.
 * @param bool $retryable Retry instruction included in the synthetic error.
 * @param string|null $wait Optional value of the Retry-After header.
 * @param int $expected Total transmissions, including the first attempt.
 */
function verifyRetry(int $status, bool $retryable, ?string $wait, int $expected): void
{
    $history = [];
    $handler = HandlerStack::create(new MockHandler([
        new Response(
            $status,
            $wait === null ? [] : ['Retry-After' => $wait],
            json_encode(['retryable' => $retryable, 'title' => 'PRIVATE', 'message' => 'PRIVATE'], JSON_THROW_ON_ERROR)
        ),
        new Response(
            202,
            ['X-Shield-Contract' => '2.0'],
            '{"code":"event_accepted","event_id":"demo","language":"ru","message":"Событие принято."}',
        ),
    ]));
    $handler->push(Middleware::history($history));
    $client = Shield::connect(
        apiKey: str_repeat('a', 48),
        baseUrl: 'https://api.example/s/'.str_repeat('f', 64),
        environment: 'test',
        domain: 'mail.example',
        policyVersion: 1,
        maxRetries: 2,
        deadlineMs: 1000,
        http: new GuzzleClient(['handler' => $handler]),
    );

    try {
        $receipt = $client->events->send(['event_id' => 'demo'], 'operation_1', language: 'ru');
        if ($receipt->language !== 'ru' || $receipt->message !== 'Событие принято.') {
            throw new RuntimeException('Неверное подтверждение события');
        }
        if ($expected !== 2) {
            throw new RuntimeException('Неверный повтор');
        }
    } catch (ShieldException $error) {
        if ($expected !== 1 || $error->status !== $status
            || $error->getMessage() !== 'request_failed' || $error->language !== 'ru'
            || str_contains($error->userMessage, 'PRIVATE') || !preg_match('/[а-я]/iu', $error->userMessage)) {
            throw $error;
        }
    }
    if (count($history) !== $expected) {
        throw new RuntimeException('Неверное число запросов');
    }

    foreach ($history as $row) {
        if ($row['request']->getHeaderLine('Idempotency-Key') !== 'operation_1'
            || $row['request']->getHeaderLine('Accept-Language') !== 'ru'
            || json_decode((string) $row['request']->getBody(), true)['language'] !== 'ru'
            || (string) $row['request']->getBody() !== (string) $history[0]['request']->getBody()
            || $row['options']['allow_redirects'] !== false
            || $row['options']['timeout'] > 1) {
            throw new RuntimeException('Нарушено условие повторной доставки');
        }
    }
}

verifyRetry(503, true, null, 2);
verifyRetry(429, true, '0', 2);
verifyRetry(409, true, null, 1);
verifyRetry(429, false, null, 1);
verifyRetry(503, true, '3600', 1);
verifyRetry(307, false, null, 1);
require __DIR__.'/endpoint.php';
echo "PHP SDK проверил шесть сценариев повторной доставки и адреса подключения.\n";

/**
 * Distinguish rate limits from an exhausted monthly quota. Check the delay,
 * retry flag and remaining mock responses together to catch a retry that
 * silently consumes an additional request.
 */
function verifyRateLimits(): void
{
    $base = 'https://api.iexexchanger.com/s/'.str_repeat('b', 64);
    $temporary = ['retryable' => true];
    $quota = ['code' => 'quota_exhausted'];

    foreach ([
        [['code' => 'rate_limited'] + $temporary, null, true, 60_000, false],
        [['code' => 'capacity_exceeded'] + $temporary, null, true, 1_000, false],
        [['code' => 'capacity_exceeded'] + $temporary, '5', true, 5_000, false],
        [$temporary, '42', true, 42_000, false],
        [$temporary, null, false, 0, false],
        [['code' => 'unknown'] + $temporary, '1', false, 0, false],
        [['status' => 503, 'code' => 'rate_limited'] + $temporary, '1', false, 0, false],
        [$quota + ['retryable' => false], null, false, 0, true],
        [$quota + $temporary, null, false, 0, false],
        [$quota, null, false, 0, false],
    ] as [$problem, $wait, $retry, $delay, $exhausted]) {
        $headers = $wait === null ? [] : ['Retry-After' => $wait];
        $mock = new MockHandler([
            new Response(429, $headers, json_encode($problem, JSON_THROW_ON_ERROR)),
            new Response(500),
        ]);
        $client = Shield::connect(
            apiKey: str_repeat('a', 48),
            baseUrl: $base,
            maxRetries: 1,
            deadlineMs: 300,
            language: 'ru',
            http: new GuzzleClient(['handler' => HandlerStack::create($mock)]),
        );

        try {
            $client->events->send(['event_id' => 'demo'], 'operation_429');

            throw new RuntimeException('Отказ ошибочно засчитан как доставка');
        } catch (ShieldException $error) {
            if ($error->status !== 429 || $error->retryable !== $retry || $error->retryAfterMs !== $delay
                || $error->quotaExhausted() !== $exhausted || $mock->count() !== 1
                || str_contains($error->userMessage, 'квоту') !== $exhausted) {
                throw new RuntimeException('Неверная обработка лимита или подсказка о квоте');
            }
        }
        $request = $mock->getLastRequest();
        if ((string) $request->getUri() !== $base.'/v1/events'
            || $request->getHeaderLine('X-Shield-Environment') !== 'live') {
            throw new RuntimeException('Изменились адрес или среда подключения');
        }
    }
}

verifyRateLimits();

/**
 * Exercise a per-call locale alongside the configured default. A later call must not
 * inherit the temporary override.
 */
function verifyLanguage(): void
{
    $history = [];
    $check = [
        'id' => 'test',
        'status' => 'passed',
        'reason' => 'test',
        'effect' => 'none',
    ];
    $payload = [
        'check_id' => '1',
        'checked_at' => gmdate('Y-m-d\TH:i:s\Z'),
        'policy_version' => 1,
        'checks' => [$check],
    ];
    $reply = static function (string $language, string $message) use ($payload): Response {
        $body = $payload + ['language' => $language, 'message' => $message];
        $body['checks'][0]['message'] = $message;

        return new Response(200, ['X-Shield-Contract' => '2.0'], json_encode($body, JSON_THROW_ON_ERROR));
    };
    $handler = HandlerStack::create(new MockHandler([
        $reply('ru', 'Готово'),
        $reply('en', 'Done'),
        new Response(200, ['X-Shield-Contract' => '2.0'], json_encode($payload, JSON_THROW_ON_ERROR)),
        $reply('ru', ''),
        $reply('en', 'Done'),
        new RuntimeException('PRIVATE'),
    ]));
    $handler->push(Middleware::history($history));
    $makeClient = static fn (?string $language): Shield => Shield::connect(
        apiKey: str_repeat('a', 48),
        baseUrl: 'https://api.example/s/'.str_repeat('f', 64),
        environment: 'test',
        domain: 'mail.example',
        policyVersion: 1,
        language: $language,
        http: new GuzzleClient(['handler' => $handler]),
    );
    $client = $makeClient('ru');
    $ip = $client->checks->ip('192.0.2.7', 'ip');
    $mail = $client->checks->email(['domain' => 'example.com'], 'email', language: 'en');

    try {
        $makeClient(null)->checks->ip('192.0.2.7', 'missing_translation');

        throw new RuntimeException('Принят неполный ответ');
    } catch (ShieldException $e) {
        if ($e->getMessage() !== 'invalid_response') {
            throw $e;
        }
    }
    if ($ip->message !== 'Готово' || $mail->checks[0]->message !== 'Done') {
        throw new RuntimeException('Неверная локализация результата');
    }

    foreach (['ru', 'en', null] as $index => $language) {
        $request = $history[$index]['request'];
        $body = json_decode((string) $request->getBody(), true, flags: JSON_THROW_ON_ERROR);
        if ($request->getHeaderLine('Accept-Language') !== ($language ?? 'en')
            || ($body['language'] ?? null) !== $language) {
            throw new RuntimeException('Нарушен выбор языка запроса');
        }
    }

    foreach (['invalid_response', 'invalid_response', 'transport_failed'] as $reason) {
        try {
            $client->checks->ip('192.0.2.7', 'bad');

            throw new RuntimeException('Ошибочный ответ принят');
        } catch (ShieldException $error) {
            if ($error->getMessage() !== $reason || $error->language !== 'ru'
                || !preg_match('/[а-я]/iu', $error->userMessage)
                || str_contains($error->userMessage, 'PRIVATE')) {
                throw $error;
            }
        }
    }

    try {
        $client->checks->ip('192.0.2.7', 'bad', 'fr');

        throw new RuntimeException('Неизвестный язык принят');
    } catch (ShieldException $error) {
        if ($error->getMessage() !== 'invalid_configuration') {
            throw $error;
        }
    }
}

verifyLanguage();
echo "PHP SDK проверил язык ответа и обработку ошибок.\n";

/**
 * Compare required fields with the original request. A syntactically valid response
 * for another attempt cannot authorize this one.
 */
function verifyResponseGuard(): void
{
    $check = [
        'id' => 'test',
        'status' => 'passed',
        'reason' => 'ok',
        'effect' => 'none',
        'message' => 'Done',
    ];
    $base = [
        'check_id' => 'id',
        'checked_at' => '2024-02-29T01:02:03.123456789Z',
        'policy_version' => 1,
        'checks' => [$check],
        'language' => 'en',
        'message' => 'Done',
    ];
    $reply = static fn (array $changes): Response => new Response(
        200,
        ['X-Shield-Contract' => '2.0'],
        json_encode($changes + $base, JSON_THROW_ON_ERROR)
    );
    $handler = new MockHandler([
        $reply(['checked_at' => '2025-02-29T00:00:00Z']),
        $reply(['check_id' => ' ']),
        $reply(['checks' => [['status' => 'new_status'] + $check]]),
        $reply(['checks' => [['observed' => -1] + $check]]),
        new Response(200, ['X-Shield-Contract' => '2.0'], str_repeat('x', 1048577)),
        new Response(503, ['Retry-After' => '-1'], 'PRIVATE'),
        static function () use ($reply): Response {
            usleep(125000);

            return $reply([]);
        },
        new Response(
            202,
            ['X-Shield-Contract' => '2.0'],
            '{"code":"event_accepted","language":"en","message":"Done"}',
        ),
        $reply([]),
    ]);
    $client = Shield::connect(
        apiKey: str_repeat('a', 48),
        baseUrl: 'https://api.example/s/'.str_repeat('f', 64),
        environment: 'test',
        domain: 'mail.example',
        policyVersion: 1,
        maxRetries: 1,
        deadlineMs: 100,
        http: new GuzzleClient(['handler' => $handler]),
    );
    $expected = array_fill(0, 5, 'invalid_response');
    array_push($expected, 'request_failed', 'deadline_exceeded', 'invalid_ack');

    foreach ($expected as $reason) {
        try {
            if ($reason === 'invalid_ack') {
                $client->events->send([], 'test');
            } else {
                $client->checks->ip('192.0.2.7', 'test');
            }

            throw new RuntimeException('Ошибочный ответ принят');
        } catch (ShieldException $error) {
            if ($error->getMessage() !== $reason || str_contains($error->userMessage, 'PRIVATE')) {
                throw $error;
            }
        }
    }
    if ($client->checks->ip('192.0.2.7', 'test')->id !== 'id') {
        throw new RuntimeException('Лишняя повторная отправка');
    }

    /*
     * Simulate applications that convert PHP warnings into exceptions. An incomplete
     * payload must produce the documented SDK failure instead.
     */
    unset($base['checks']);
    $handler->append(new Response(200, ['X-Shield-Contract' => '2.0'], json_encode($base, JSON_THROW_ON_ERROR)));
    set_error_handler(static function (int $severity, string $message): never {
        throw new ErrorException($message, severity: $severity);
    });

    try {
        $client->checks->ip('192.0.2.7', 'missing_checks');

        throw new RuntimeException('Ответ без обязательных проверок принят');
    } catch (ShieldException $error) {
        if ($error->getMessage() !== 'invalid_response' || $error->retryable) {
            throw $error;
        }
    } finally {
        restore_error_handler();
    }

    foreach ([
        "mai\u{034f}l.example",
        "mai\u{fe0f}l.example",
        "mai\u{e0100}l.example",
        str_repeat('@', 5000),
    ] as $domain) {
        try {
            MailFeatures::extract('name@'.$domain, str_repeat('x', 48));

            throw new RuntimeException('Ошибочный адрес принят');
        } catch (InvalidArgumentException) {
            /*
             * Reject the invalid input before computing references. No raw mailbox data should
             * escape through the exception.
             */
        }
    }
}

verifyResponseGuard();
echo "PHP SDK проверил границы ответа и таймауты.\n";

/**
 * Do not turn a malformed decision into a synthetic approval. The caller needs the
 * original failure category to recover safely.
 */
function verifyAssessmentBoundary(): void
{
    $context = [
        'attempt_id' => 'demo',
        'flow_id' => 'flow',
        'action' => 'auth.register',
        'channel' => 'web',
    ];
    $base = AssessmentResponse::forAttempt($context);
    $check = $base['checks'][0];
    /*
     * Share boundary vectors with the other SDK. Preserve exact integer constraints and
     * reject out-of-range counters.
     */
    $vectors = json_decode(
        file_get_contents(__DIR__.'/fixtures/sdk/risk-contract.json'),
        true,
        flags: JSON_THROW_ON_ERROR,
    );
    $raw = json_encode($base, JSON_THROW_ON_ERROR);
    $invalid = [
        '{"deci\u0073ion":"block",'.substr($raw, 1),
        str_replace('"reason_codes":[]', '"reason_codes":{}', $raw),
        str_replace('"passed"', '"missing","status":"passed"', $raw),
    ];

    foreach ([
        ...$vectors['invalid'],
        ['sdk_version' => 'other_client'],
        ['checks' => [['confidence' => 'unknown'] + $check]],
        ['decision' => 'limit'], ['retry_after_seconds' => 2], ['campaign_truncated' => 'false'],
        ['network_evidence' => [false]], ['model' => ['applied' => false]],
        ['checks' => [['suggested_domain' => []] + $check]],
        ['expires_at' => gmdate('c', time() + 90000)],
        ['evaluated_at' => gmdate('c', time() + 120)],
    ] as $patch) {
        $invalid[] = json_encode($patch + $base, JSON_THROW_ON_ERROR);
    }
    $responses = array_map(
        static fn (string $text): Response => new Response(200, ['X-Shield-Contract' => '2.0'], $text),
        $invalid,
    );
    $responses[] = new Response(200, ['X-Shield-Contract' => '2.0'], $raw);
    $responses[] = new Response(200, ['X-Shield-Contract' => '2.0'], $raw);

    foreach ($vectors['valid'] as $patch) {
        $patch['risk_band'] = RiskBands::band($patch['risk_score']);
        $responses[] = new Response(200, ['X-Shield-Contract' => '2.0'], json_encode($patch + $base, JSON_THROW_ON_ERROR));
    }
    $mock = new MockHandler($responses);
    $token = bin2hex(random_bytes(32));
    $client = Shield::connect(
        apiKey: $token,
        baseUrl: 'https://api.example/s/'.str_repeat('f', 64),
        environment: 'test',
        domain: 'mail.example',
        policyVersion: 1,
        http: new GuzzleClient(['handler' => HandlerStack::create($mock)]),
    );

    $attempt = $context + [
        'occurred_at' => gmdate('c'),
        'actor' => ['type' => 'guest', 'session_ref' => 'session'],
        'email' => ['domain' => 'unit.example', 'address_ref' => 'recipient'],
    ];

    foreach ([
        'sdk_version' => null,
        'password' => 'PRIVATE',
        'actor' => ['secret' => 'PRIVATE'],
        'flow_id' => str_repeat('x', 65536),
    ] as $field => $value) {
        try {
            $client->checks->assess([$field => $value] + $attempt, 'demo');

            throw new RuntimeException('Нарушено ограничение запроса');
        } catch (ShieldException $error) {
            if ($error->getMessage() !== 'invalid_payload' || $mock->count() !== count($responses)) {
                throw $error;
            }
        }
    }

    foreach ($vectors['bad_behavior'] as $behavior) {
        try {
            $client->checks->assess(['behavior' => $behavior] + $attempt, 'demo');

            throw new RuntimeException('Ошибочный блок действий покинул проект');
        } catch (ShieldException $error) {
            if ($error->getMessage() !== 'invalid_payload' || $mock->count() !== count($responses)) {
                throw $error;
            }
        }
    }

    foreach ($invalid as $_) {
        try {
            $client->checks->assess($attempt, 'demo');

            throw new RuntimeException('Нарушение структуры отчёта принято');
        } catch (ShieldException $error) {
            if (!in_array($error->getMessage(), ['invalid_response', 'invalid_expiration'], true) || $error->retryable) {
                throw $error;
            }
        }
    }
    if (!$client->checks->assess($attempt, 'demo')->verdict->permits(new DateTimeImmutable())) {
        throw new RuntimeException('Отклонён корректный ответ');
    }
    $screen = $client->checks->screen(
        email: 'reader@example.org',
        ip: '8.8.8.8',
        context: $context,
    );

    if (!$screen->verdict->permits(new DateTimeImmutable()) || $screen->id !== 'test') {
        throw new RuntimeException('Screening lost the assessment identity or decision.');
    }

    $refs = NetworkFeatures::extract('192.0.2.5', null, [], str_repeat('z', 32), 'demo', ['country' => 'fr']);
    if (($refs['country_ref'] ?? null) !== $vectors['country_ref'] || isset($refs['country'])) {
        throw new RuntimeException('Неверная ссылка на страну');
    }
    $network = $refs + ['source' => 'local', 'observed_at' => gmdate('c')];

    foreach ($vectors['valid'] as $patch) {
        $report = $client->checks->assess(['network' => $network, 'behavior' => $vectors['behavior']] + $attempt, 'demo');
        if ($report->risk->score !== $patch['risk_score'] || $report->risk->band !== $patch['risk_band']
            || ($report->risk->breakdown === null ? null : get_object_vars($report->risk->breakdown)) !== $patch['risk'] || $report->risk->confidence !== 'high') {
            throw new RuntimeException('Пропущен или изменён компонент оценки');
        }
    }
    $plain = Shield::connect(
        apiKey: $token,
        baseUrl: 'https://api.example/s/'.str_repeat('f', 64),
        environment: 'test',
        domain: 'mail.example',
        policyVersion: 1,
    );
    if (str_contains(var_export($plain, true), $token) || str_contains(print_r($plain, true), $token)) {
        throw new RuntimeException('Секрет попал в отладочное представление');
    }
}

verifyRetry(503, false, null, 1);
verifyAssessmentBoundary();
echo "PHP SDK проверил приватность исходных данных и однозначность отчётов.\n";

$pause = new ShieldException('request_failed', 429, true, language: 'ru');
$exhausted = new ShieldException('request_failed', 429, false, language: 'ru');
if ($pause->userMessage === $exhausted->userMessage) {
    throw new RuntimeException('Пауза и исчерпанная квота должны различаться');
}

/*
 * Keep local budget failures, server limits and uncertain acknowledgements
 * distinguishable so operational counters can be reconciled independently.
 */
foreach ([
    [$pause, 'http_429', 'deferred'],
    [$exhausted, 'http_429', 'unavailable'],
    [
        new ShieldException('request_failed', 429, problem: 'quota_exhausted'),
        'quota_exhausted',
        'quota_exhausted',
    ],
    [new ShieldException('request_failed', 503, true, problem: 'commit_unknown'), 'reconcile', 'deferred'],
    [new ShieldException('request_failed', 503, true), 'reconcile', 'deferred'],
    [new ShieldException('request_failed', 503, true, problem: 'busy'), 'unavailable', 'deferred'],
    [new ShieldException('request_failed', 504, true), 'reconcile', 'deferred'],
] as [$failure, $category, $status]) {
    if ($failure->transportCategory() !== $category || $failure->pendingStatus() !== $status) {
        throw new RuntimeException('Неоднозначная классификация технического сбоя');
    }
}

/**
 * IDNA implementations may discard invisible characters. Reject ambiguous input before
 * runtime-dependent normalization occurs.
 */
function verifyMailProfile(): void
{
    $salt = str_repeat('x', 48);
    $vectors = json_decode(
        file_get_contents(__DIR__.'/fixtures/sdk/mail-contract.json'),
        true,
        flags: JSON_THROW_ON_ERROR,
    );
    $invalid = $vectors['invalid'];

    foreach ($vectors['invisible'] as $symbol) {
        $invalid[] = 'ma'.$symbol.'il@example.test';
        $invalid[] = 'mail@ex'.$symbol.'ample.test';
    }

    foreach ($invalid as $address) {
        try {
            MailFeatures::extract($address, $salt);

            throw new RuntimeException('Некорректный адрес принят при расчёте признаков');
        } catch (InvalidArgumentException $error) {
            if (str_contains($error->getMessage(), $address)) {
                throw new RuntimeException('Адрес попал в сообщение об ошибке');
            }
        }
    }

    foreach ($vectors['smtpUtf8'] as $address) {
        MailFeatures::extract($address, $salt, true);
    }

    foreach ($vectors['valid'] as [$address, $domain]) {
        $features = MailFeatures::extract($address, $salt, false);
        $canonical = MailFeatures::extract('mail@'.$domain, $salt, false);
        if ($features['domain'] !== $domain || $features !== $canonical) {
            throw new RuntimeException('IDN и его ASCII-запись дали разные признаки');
        }
    }
}

verifyMailProfile();

/*
 * Use the same boundary cases in both languages. This prevents server and client
 * validation from drifting at numeric limits.
 */
$reserveContract = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/reserve-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);

foreach (['valid' => true, 'invalid' => false] as $group => $expected) {
    foreach ($reserveContract[$group] as $update) {
        $fields = ['exchange' => ['pressure' => array_replace($reserveContract['sample'], $update)]];
        if (CommandSchema::accepts(Operation::Assess, $fields) !== $expected) {
            throw new RuntimeException('Нарушена согласованность счётчиков резерва');
        }
    }
}

/*
 * Deliberately vary the queue callback result for the same public form.
 * Neither locale may reveal account existence or enqueue status to a visitor.
 */
foreach (['ru', 'en'] as $language) {
    foreach (['register', 'reset', 'change', 'exchange', 'support'] as $purpose) {
        $receipts = [];

        foreach (['first', 'second'] as $recipient) {
            $receipts[] = PublicMail::accept(
                $recipient.'@mail.example',
                str_repeat('s', 32),
                $purpose,
                $recipient,
                'order',
                static function (array $request) use ($recipient): bool {
                    if (str_contains(json_encode($request, JSON_THROW_ON_ERROR), '@')
                        || !preg_match('/^[a-f0-9]{64}$/D', $request['family_v2_ref'])) {
                        throw new RuntimeException('Исходный адрес оказался в очереди');
                    }

                    return $recipient === 'first';
                },
                $language,
            );
        }
        if ($receipts[0] !== $receipts[1] || $receipts[0] !== PublicMail::receipt($language)) {
            throw new RuntimeException('Публичная форма раскрыла существование аккаунта');
        }
    }
}

/*
 * Optional diagnostics must still satisfy their declared constraints. Omitted metadata
 * must remain distinct from a malformed object.
 */
$observations = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/observation-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);

foreach (['valid' => true, 'invalid' => false] as $group => $expected) {
    foreach ($observations[$group] as $fields) {
        if (EvidenceValidator::accepts($fields) !== $expected) {
            throw new RuntimeException('Несогласованные наблюдения и результаты пилота');
        }
    }
}

foreach ([0, 36500, 36501, -1, '1', true] as $age) {
    $expected = is_int($age) && $age >= 0 && $age <= 36500;
    $fields = ['actor' => ['account_age_days' => $age]];
    if (CommandSchema::accepts(Operation::Assess, $fields) !== $expected) {
        throw new RuntimeException('Возраст аккаунта вне границ');
    }
}
echo "Проверены границы резерва, пилот, почтовые наблюдения и единый ответ всех форм.\n";

/*
 * Field names may be valid even when their content is not. Exercise unexpected
 * representations inside allowed fields.
 */
$requests = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/input-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);

foreach (['valid' => true, 'invalid' => false] as $group => $expected) {
    foreach ($requests[$group] as $fields) {
        if (CommandSchema::accepts(Operation::Assess, $fields) !== $expected) {
            throw new RuntimeException('Неверные форматы серверных ссылок или измерений');
        }
    }
}

$ambiguous = new MockHandler([
    new Response(503, [], '{"retryable":false,"retryable":true}'),
    new Response(
        202,
        ['X-Shield-Contract' => '2.0'],
        '{"event_id":"should_not_retry","code":"event_accepted"}',
    ),
]);
$client = Shield::connect(
    apiKey: str_repeat('s', 48),
    baseUrl: 'https://api.example/s/'.str_repeat('f', 64),
    environment: 'test',
    domain: 'mail.example',
    policyVersion: 1,
    maxRetries: 1,
    http: new GuzzleClient(['handler' => HandlerStack::create($ambiguous)]),
);

try {
    $client->events->send(['event_id' => 'should_not_retry'], 'malformed');

    throw new RuntimeException('Повтор после неоднозначной ошибки');
} catch (ShieldException $error) {
    if ($error->retryable || $error->status !== 503 || $ambiguous->count() !== 1) {
        throw $error;
    }
}

/**
 * Check the site domain independently from the email domain on every route.
 * A fixed HTTP denial lets the test inspect outbound fields without using
 * any operation-specific success payload.
 *
 * @param string|null $domain Configured site name or null for a project-wide key.
 */
function verifyProjectDomain(?string $domain): void
{
    $history = [];
    $handler = HandlerStack::create(new MockHandler(array_fill(0, 4, new Response(403))));
    $handler->push(Middleware::history($history));
    $http = new GuzzleClient(['handler' => $handler]);
    $token = str_repeat('s', 48);
    $client = $domain === null
        ? Shield::connect(
            apiKey: $token,
            baseUrl: 'https://api.example/s/'.str_repeat('f', 64),
            http: $http,
        )
        : Shield::connect(
            apiKey: $token,
            baseUrl: 'https://api.example/s/'.str_repeat('f', 64),
            environment: 'test',
            domain: $domain,
            policyVersion: 1,
            http: $http,
        );

    $attempt = [
        'domain' => 'foreign.example',
        'attempt_id' => 'attempt',
        'flow_id' => 'flow',
        'action' => 'auth.register',
        'occurred_at' => '2026-12-26T12:00:00Z',
    ];
    $mail = ['domain' => 'mail.example', 'address_ref' => 'alias'];
    $calls = [
        'assess' => fn (): Assessment => $client->checks->assess($attempt + [
            'actor' => ['type' => 'guest', 'session_ref' => 'session'],
            'email' => $mail,
            'channel' => 'web',
        ], 'attempt'),
        'events' => fn (): array => $client->events->send($attempt + [
            'type' => 'local.denied',
            'event_id' => 'event',
            'policy_version' => 2,
        ], 'event'),
        'email/check' => fn (): array => $client->checks->email($mail, 'email'),
        'ip/check' => fn (): array => $client->checks->ip('192.0.2.7', 'ip'),
    ];

    foreach ($calls as $path => $call) {
        try {
            $call();

            throw new RuntimeException('Смена домена скрыла отказ в доступе');
        } catch (ShieldException $error) {
            if ($error->status !== 403 || $error->retryable) {
                throw $error;
            }
        }
        $request = array_pop($history)['request'];
        $body = json_decode((string) $request->getBody(), true, flags: JSON_THROW_ON_ERROR);
        if ($request->getUri()->getPath() !== '/s/'.str_repeat('f', 64).'/v1/'.$path
            || $request->getHeaderLine('X-Shield-Environment') !== ($domain === null ? 'live' : 'test')
            || array_key_exists('domain', $body) !== ($domain !== null)
            || ($body['domain'] ?? null) !== $domain
            || $body['policy_version'] !== ($path === 'events' ? 2 : 1)
            || (in_array($path, ['email/check', 'assess'], true) && $body['email'] !== $mail)) {
            throw new RuntimeException('Нарушен контракт домена проекта для '.$path);
        }
    }
}

verifyProjectDomain(null);
verifyProjectDomain('shop.example');

/*
 * Reconcile uncertain commits with the original operation key. The recovery action
 * must not create a fresh billable attempt.
 */
$cases = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/recovery-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);

foreach ($cases as [$status,$code,$retryable,$defer,$deny]) {
    $response = new Response($status, [], json_encode(compact('code', 'retryable'), JSON_THROW_ON_ERROR));
    $transport = new GuzzleClient(['handler' => HandlerStack::create(new MockHandler([$response]))]);
    $client = Shield::connect(
        apiKey: str_repeat('a', 48),
        baseUrl: 'https://api.example/s/'.str_repeat('f', 64),
        environment: 'test',
        domain: 'mail.example',
        policyVersion: 1,
        http: $transport,
    );

    try {
        $client->events->send(['event_id' => 'demo'], 'operation_1');

        throw new LogicException('Отказ обработан как результат');
    } catch (ShieldException $error) {
        if ($error->recoveryAction('defer') !== $defer || $error->recoveryAction('deny') !== $deny ||
            $error->recoveryAction() !== $deny || str_contains(json_encode($error, JSON_THROW_ON_ERROR), 'UNTRUSTED')) {
            throw new LogicException('Нарушен контракт при сбое');
        }
    }
}

foreach ([
    'transport_failed',
    'deadline_exceeded',
    'invalid_response',
    'context_mismatch',
    'invalid_expiration',
] as $reason) {
    if ((new ShieldException($reason))->recoveryAction('defer') !== 'reconcile') {
        throw new LogicException('Требуется сверка неопределённого результата');
    }
}

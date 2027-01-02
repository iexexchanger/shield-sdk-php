<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Tests;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\Psr7\Response;
use IEXExchanger\Shield\Modules\Checks\AssessmentInput;
use IEXExchanger\Shield\Modules\Checks\Input;
use IEXExchanger\Shield\Modules\Checks\SignalCatalog;
use IEXExchanger\Shield\Shield;
use IEXExchanger\Shield\ShieldException;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/**
 * Сверяет клиент с примером от настоящего движка. Запросы замыкаются
 * на локальный обработчик без сети и действующих реквизитов.
 */
final class AnalysisTest extends TestCase
{
    /** Именованные параметры, пакет и одиночный вызов используют один формат. */
    public function testStructuredRequest(): void
    {
        $item = new AssessmentInput(network: ['ip_ref' => str_repeat('a', 64)], behavior: ['automated' => false], label: 'checkout');
        $chunk = $this->client(new MockHandler())->checks->batches([$item], 'run01')->current();
        self::assertSame($item->toArray(), $chunk['items'][0]);
        self::assertFalse($chunk['items'][0]['behavior']['automated']);
        self::assertArrayNotHasKey('subject_ref', $chunk['items'][0]);
        self::assertSame(100, SignalCatalog::DEFAULTS['domain_denied']['weight']);
        self::assertStringNotContainsString(str_repeat('a', 64), print_r($item, true));
        $this->expectException(ShieldException::class);
        new AssessmentInput(network: ['ip' => '192.0.2.1', 'ip_ref' => str_repeat('a', 64)]);
    }

    /** Загружает общий для двух SDK запрос и отчёт. */
    private function fixture(): array
    {
        return json_decode(file_get_contents(__DIR__.'/../fixtures/sdk/analysis-contract.json'), true, flags: JSON_THROW_ON_ERROR);
    }

    /** Использует только тестовое подключение с подготовленным ответом. */
    private function client(MockHandler $handler, int $maxRetries = 0): Shield
    {
        return Shield::connect(str_repeat('x', 40), 'https://shield.example/shield/s/'.str_repeat('f', 64), environment: 'test', maxRetries: $maxRetries, http: new Client(['handler' => $handler]));
    }

    /** Проверяет точный состав запроса, шкалу из ответа и нулевой вес. */
    public function testAnalysis(): void
    {
        $fixture = $this->fixture();
        $handler = new MockHandler([new Response(200, ['X-Shield-Contract' => '1.0', 'Content-Type' => 'application/json'], json_encode($fixture['report'], JSON_THROW_ON_ERROR))]);
        $report = $this->client($handler)->checks->assess($fixture['request']);
        self::assertSame('/shield/s/'.str_repeat('f', 64).'/v1/assess', $handler->getLastRequest()->getUri()->getPath());
        self::assertSame($fixture['request'], json_decode((string) $handler->getLastRequest()->getBody(), true, flags: JSON_THROW_ON_ERROR));
        self::assertSame($fixture['report'], $report->jsonSerialize());
        self::assertSame('R6', $report->band);
        self::assertSame('low', $report->level);
        self::assertSame(7, $report->percent);
        self::assertSame('R6', $report->bandName);
        self::assertTrue(Input::valid(['behavior' => ['automated' => false], 'risk_settings' => ['weights' => ['vpn' => 0]]]));
    }

    /** Проверяет строгий режим и независимость запрета от низкого балла. */
    public function testMandatoryRule(): void
    {
        $fixture = $this->fixture();
        $request = $fixture['request'] + ['network' => ['ip' => '192.0.2.1', 'session_ref' => str_repeat('a', 64)], 'subject_ref' => str_repeat('b', 64)];
        $report = $fixture['report'] + ['enforcement' => ['block_required' => true, 'reasons' => ['WINDOW_CLOSED']],
            'network' => ['status' => 'unknown', 'connection_type' => 'unknown', 'tor' => false, 'vpn' => null, 'hosting' => null, 'residential_proxy' => null, 'proxy' => null, 'reputation' => ['status' => 'unknown', 'abuse_score' => null]]];
        $headers = ['X-Shield-Contract' => '1.0', 'Content-Type' => 'application/json'];
        $ok = new Response(200, $headers, json_encode($report, JSON_THROW_ON_ERROR));
        $report['enforcement']['block_required'] = false;
        $bad = new Response(200, $headers, json_encode($report, JSON_THROW_ON_ERROR));
        $client = $this->client(new MockHandler([$ok, $bad]));
        $check = $client->checks->assess($request);
        self::assertTrue($check->enforcement['block_required']);
        self::assertFalse($check->network['tor']);
        self::assertFalse(Input::valid(['subject_ref' => 'plain'] + $request));
        $this->expectException(ShieldException::class);
        $client->checks->assess($request);
    }

    /** Исключает отправку ключа на соседний сервис общего шлюза. */
    public function testRejectsAnotherService(): void
    {
        $this->expectException(ShieldException::class);
        Shield::connect(str_repeat('x', 40), 'https://api.example/rates/s/'.str_repeat('f', 64));
    }

    /** Отклоняет пустые документы, неоднозначные границы и посторонние поля. */
    public function testInvalidInput(): void
    {
        $request = $this->fixture()['request'];
        $scale = [['name' => 'low', 'min' => 0], ['name' => 'medium', 'min' => 40], ['name' => 'high', 'min' => 70], ['name' => 'critical', 'min' => 95]];
        self::assertTrue(Input::levels($scale));
        $scale[1]['name'] = 'moderate';
        self::assertFalse(Input::levels($scale));
        self::assertFalse(Input::valid([]));
        self::assertFalse(Input::valid(['label' => 'example']));

        foreach ([['action' => 'signup'], ['marks' => ['x', 'x']], ['risk_settings' => ['weights' => ['x' => 0]]], ['risk_settings' => ['thresholds' => [1, 1, 2, 3, 4, 5]]]] as $change) {
            self::assertFalse(Input::valid($change + $request));
        }
    }

    /** Успешный HTTP-статус сам по себе не подтверждает содержание квитанции. */
    public function testInconsistentReport(): void
    {
        $fixture = $this->fixture();

        $invalid = [
            ['label' => 'wrong'],
            ['domain_policy' => ['source' => 'project', 'match' => 'allow', 'domain_allowed' => true, 'level_allowed' => null]],
            ['decision' => 'allow'],
            ['applied_decision' => 'allow'],
            ['checks' => [['action' => 'send'] + $fixture['report']['checks'][0]]],
            ['risk_band' => 'R0'],
            ['risk_score' => 8],
            ['risk_percent' => 8],
            ['risk_level' => 'high'],
            ['risk_band_name' => 'Custom'],
            ['levels' => []],
            ['levels' => [['name' => 'low', 'min' => 0], ['name' => 'medium', 'min' => 30], ['name' => 'severe', 'min' => 70]]],
            ['risk_score' => 9, 'risk' => ['behavior' => 9] + $fixture['report']['risk']],
            ['assessment_status' => 'not_assessed', 'risk' => null, 'risk_band' => null, 'risk_score' => null],
            ['assessment_status' => 'partial'],
            ['marks' => []],
            ['reasons' => []],
            [],
        ];

        foreach ($invalid as $change) {
            $body = json_encode($change + $fixture['report'], JSON_THROW_ON_ERROR);
            $handler = new MockHandler([new Response(200, ['X-Shield-Contract' => $change === [] ? '9.9' : '1.0', 'Content-Type' => 'application/json'], $body)]);

            try {
                $this->client($handler)->checks->assess($fixture['request']);
                self::fail('Клиент принял несогласованный ответ');
            } catch (ShieldException $error) {
                self::assertSame('invalid_response', $error->getMessage());
            }
        }
    }

    /** Подтверждает независимость допуска по домену и уровню. */
    public function testDomainPolicy(): void
    {
        $fixture = $this->fixture();
        $request = $fixture['request'] + ['email' => ['domain' => 'example.org']];
        $policy = ['source' => 'project', 'match' => 'deny', 'domain_allowed' => false, 'level_allowed' => true];
        $responses = [];

        foreach ([$policy, ['domain_allowed' => true] + $policy, ['action' => 'accept'] + $policy, ['source' => 'rule'] + $policy] as $case) {
            $body = json_encode(['domain_policy' => $case] + $fixture['report'], JSON_THROW_ON_ERROR);
            $responses[] = new Response(200, ['X-Shield-Contract' => '1.0', 'Content-Type' => 'application/json'], $body);
        }
        $client = $this->client(new MockHandler($responses));
        self::assertSame($policy, $client->checks->assess($request)->domainPolicy);

        for ($i = 1;$i < count($responses);$i++) {
            try {
                $client->checks->assess($request);
                self::fail('Клиент принял противоречивый результат проверки домена');
            } catch (ShieldException $error) {
                self::assertSame('invalid_response', $error->getMessage());
            }
        }
    }

    /** Проверяет отказы до отправки и обработку некорректных снимков при HTTP 200. */
    public function testUsage(): void
    {
        $usage = json_decode(file_get_contents(__DIR__.'/../fixtures/sdk/usage-contract.json'), true, flags: JSON_THROW_ON_ERROR);
        $headers = ['X-Shield-Contract' => '1.0', 'Content-Type' => 'application/json'];
        $handler = new MockHandler([new Response(200, $headers, json_encode($usage['snapshot'], JSON_THROW_ON_ERROR))]);
        $reports = $this->client($handler)->reports;

        foreach ($usage['invalid_queries'] as $change) {
            try {
                $reports->usage($change + $usage['query']);
                self::fail('Клиент отправил некорректный интервал');
            } catch (ShieldException $error) {
                self::assertSame('invalid_payload', $error->getMessage());
            }
        }
        self::assertNull($handler->getLastRequest());
        self::assertSame($usage['snapshot'], $reports->usage($usage['query']));

        $project = ['balance' => $usage['project_balance']] + $usage['snapshot'];
        $handler->append(new Response(200, $headers, json_encode($project, JSON_THROW_ON_ERROR)));
        self::assertSame($project, $reports->usage($usage['query']));

        $invalid = $usage['invalid_snapshots'];

        foreach ($usage['invalid_periods'] as $period) {
            $invalid[] = ['balance' => array_replace_recursive($usage['project_balance'], $period)];
        }

        foreach ($invalid as $change) {
            $handler->append(new Response(200, $headers, json_encode($change + $usage['snapshot'], JSON_THROW_ON_ERROR)));

            try {
                $reports->usage($usage['query']);
                self::fail('Клиент принял некорректный снимок расхода');
            } catch (ShieldException $error) {
                self::assertSame('invalid_response', $error->getMessage());
            }
        }
    }

    /** Временная недоступность не должна создавать новое платное измерение. */
    public function testRetryKeepsTheSameKeyAndBody(): void
    {
        $fixture = $this->fixture();
        $requests = [];
        $respond = static function (RequestInterface $request) use (&$requests, $fixture): Response {
            $requests[] = [$request->getHeaderLine('Idempotency-Key'), (string) $request->getBody()];
            if (count($requests) === 1) {
                return new Response(503, [], '{"retryable":true}');
            }

            return new Response(200, ['X-Shield-Contract' => '1.0', 'Content-Type' => 'application/json'], json_encode($fixture['report'], JSON_THROW_ON_ERROR));
        };
        $client = $this->client(new MockHandler([$respond, $respond]), 1);
        $report = $client->checks->assess($fixture['request'], 'same-request');
        self::assertSame(7, $report->score);
        self::assertCount(2, $requests);
        self::assertSame('same-request', $requests[0][0]);
        self::assertSame($requests[0], $requests[1]);
        self::assertSame($fixture['request'], json_decode($requests[1][1], true, flags: JSON_THROW_ON_ERROR));
    }

    /** Один пакет проверяется целиком до начала любого сетевого обмена. */
    public function testInvalidBatchNeverLeavesProcess(): void
    {
        $handler = new MockHandler([]);
        $client = $this->client($handler);
        $row = $this->fixture()['request'];

        foreach ([[], [$row, []], array_fill(0, 33, $row), [['domain' => 'other.example'] + $row]] as $invalid) {
            try {
                $client->checks->batch($invalid, 'many');
                self::fail('Неверный пакет принят');
            } catch (ShieldException $failure) {
                self::assertSame('invalid_payload', $failure->getMessage());
            }
        }
        self::assertNull($handler->getLastRequest());
    }

    /** Персональный язык запроса сохраняется и при ошибке подтверждения пакета. */
    public function testBatchAcknowledgementAndLocale(): void
    {
        $fixture = $this->fixture();
        $headers = ['X-Shield-Contract' => '1.0', 'Content-Type' => 'application/json'];
        $job = ['job_id' => 'job_'.str_repeat('a', 32), 'count' => 1];
        $handler = new MockHandler([
            new Response(202, $headers, json_encode($job + ['language' => 'ru'], JSON_THROW_ON_ERROR)),
            new Response(200, $headers, json_encode(['language' => 'en', 'reports' => [$fixture['report']]], JSON_THROW_ON_ERROR)),
            new Response(202, $headers, json_encode(['language' => 'ru', 'count' => 2] + $job, JSON_THROW_ON_ERROR)),
        ]);
        $client = $this->client($handler);
        self::assertSame($job, $client->checks->submitBatch([$fixture['request']], 'many', 'ru'));
        self::assertSame(7, $client->checks->batch([$fixture['request']], 'many')[0]->percent);

        try {
            $client->checks->submitBatch([$fixture['request']], 'many', 'ru');
            self::fail('Подтверждение чужого размера принято');
        } catch (ShieldException $failure) {
            self::assertSame('invalid_response', $failure->getMessage());
            self::assertSame('ru', $failure->language);
        }
    }

    /** Источник читается до границы текущего пакета и не затрагивает сеть. */
    public function testImportBackpressure(): void
    {
        $fixture = $this->fixture();
        $reads = 0;
        $source = static function () use (&$reads, $fixture): \Generator {
            for ($index = 0; $index < 3; $index++) {
                $reads++;
                yield $fixture['request'];
            }
        };
        $checks = $this->client(new MockHandler([]))->checks;
        $stream = $checks->batches($source(), 'customers', 2);
        self::assertSame('stream_customers_0', $stream->current()['key']);
        self::assertCount(2, $stream->current()['items']);
        self::assertSame(2, $reads);
        $stream->next();
        self::assertSame('stream_customers_1', $stream->current()['key']);
        self::assertCount(1, $stream->current()['items']);
        $stream->next();
        self::assertFalse($stream->valid());
        $this->expectException(ShieldException::class);
        $checks->batches($source(), 'customers', 33)->current();
    }

    /** Некорректный идентификатор и пустая строка не порождают пригодный к отправке пакет. */
    public function testImportValidation(): void
    {
        $checks = $this->client(new MockHandler([]))->checks;
        self::assertFalse($checks->batches([], 'empty')->valid());

        foreach (['', '_hidden', str_repeat('a', 53), "id\n"] as $invalid) {
            try {
                $checks->batches([], $invalid)->current();
                self::fail('Принят неверный идентификатор импорта');
            } catch (ShieldException $failure) {
                self::assertSame('invalid_payload', $failure->getMessage());
            }
        }

        $this->expectException(ShieldException::class);
        $checks->batches([[]], 'customers')->current();
    }
}

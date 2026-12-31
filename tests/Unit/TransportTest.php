<?php

declare(strict_types=1);

use GuzzleHttp\Client as Guzzle;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use GuzzleHttp\RequestOptions;
use IEXExchanger\Shield\Core\Configuration\Credentials;
use IEXExchanger\Shield\Core\Http\JsonDocument;
use IEXExchanger\Shield\Core\Http\ResponseDecoder;
use IEXExchanger\Shield\Core\Http\WireResponse;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Core\Protocol\Request;
use IEXExchanger\Shield\Shield;
use IEXExchanger\Shield\ShieldException;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamInterface;

/**
 * Exercise the HTTP boundary before the SDK maps fields into application models.
 * A malformed document or a failed response reader must not look like a valid result.
 */
final class TransportTest extends TestCase
{
    /**
     * A gateway can time out after the service has committed the check.
     * A later capacity or authorization failure describes that retry only.
     * Keep its status and delay without permitting a new business action.
     */
    public function testRetryDoesNotEraseAnUnconfirmedAttempt(): void
    {
        $busy = new Response(503, [], '{"code":"busy","retryable":true}');
        $unknown = new Response(503, [], '{"code":"commit_unknown","retryable":true}');
        $limited = new Response(429, ['Retry-After' => '4'], '{"code":"rate_limited","retryable":true}');

        foreach ([
            [new Response(504), $busy, 0],
            [$unknown, $limited, 4000],
            [$unknown, new Response(403), 0],
        ] as [$first, $last, $delay]) {
            $handler = new MockHandler([$first, $last]);
            $client = Shield::connect(
                apiKey: str_repeat('k', 48),
                baseUrl: 'https://api.example/s/'.str_repeat('a', 64),
                maxRetries: 1,
                http: new Guzzle(['handler' => HandlerStack::create($handler)]),
            );

            try {
                $client->checks->screen(ip: '1.1.1.1');
                self::fail('No receipt was returned for this attempt.');
            } catch (ShieldException $failure) {
                self::assertCount(0, $handler);
                self::assertSame($last->getStatusCode(), $failure->status);
                self::assertSame($delay, $failure->retryAfterMs);
                self::assertTrue($failure->uncertainCommit());
                self::assertSame('reconcile', $failure->recoveryAction('defer'));
                self::assertSame('reconcile', $failure->transportCategory());
            }
        }
    }

    /**
     * A JSON error must be an object. Falling back to the default 503
     * retry for a list or scalar would silently discard the error and
     * consume another transmission under the same operation key.
     */
    public function testMalformedErrorEnvelopesCannotAuthorizeRetries(): void
    {
        foreach ([
            '[{"retryable":false}]',
            'false',
            'null',
            '503',
            '"unavailable"',
            '{"code":null,"retryable":true}',
            '{"code":["busy"],"retryable":true}',
        ] as $raw) {
            $handler = new MockHandler([new Response(503, [], $raw), new Response(403)]);
            $client = Shield::connect(
                apiKey: str_repeat('k', 48),
                baseUrl: 'https://api.example/s/'.str_repeat('a', 64),
                maxRetries: 1,
                http: new Guzzle(['handler' => HandlerStack::create($handler)]),
            );

            try {
                $client->checks->ip('192.0.2.1', 'check_one');
                self::fail('An invalid error document cannot confirm a check.');
            } catch (ShieldException $error) {
                self::assertSame('invalid_response', $error->getMessage());
                self::assertSame(503, $error->status);
                self::assertFalse($error->retryable);
                self::assertSame(1, $handler->count());
            }
        }
    }

    /**
     * Connection defaults supplied by a host application must not override Shield's
     * transfer policy. Each exchange receives a fresh bounded sink, even on retries.
     */
    public function testGuzzleAppliesTheConnectionPolicyToEveryAttempt(): void
    {
        $history = [];
        $handler = new MockHandler([new Response(503), new Response(403)]);
        $stack = HandlerStack::create($handler);
        $stack->push(Middleware::history($history));
        $http = new Guzzle([
            'handler' => $stack,
            RequestOptions::ALLOW_REDIRECTS => true,
            RequestOptions::TIMEOUT => 30,
        ]);
        $client = Shield::connect(
            apiKey: str_repeat('k', 48),
            baseUrl: 'https://api.example/s/'.str_repeat('a', 64),
            maxRetries: 1,
            deadlineMs: 2000,
            http: $http,
        );

        try {
            $client->checks->email(['domain' => 'example.org'], 'step_001');
            self::fail('A missing receipt must stop the check.');
        } catch (ShieldException $failure) {
            self::assertSame(403, $failure->status);
        }

        self::assertCount(2, $history);

        foreach ($history as $attempt) {
            $options = $attempt['options'];
            self::assertSame(['https'], $options[RequestOptions::PROTOCOLS]);
            self::assertTrue($options[RequestOptions::VERIFY]);
            self::assertFalse($options[RequestOptions::ALLOW_REDIRECTS]);
            self::assertFalse($options[RequestOptions::DEBUG]);
            self::assertInstanceOf(StreamInterface::class, $options[RequestOptions::SINK]);
            self::assertGreaterThan(0, $options[RequestOptions::CONNECT_TIMEOUT]);
            self::assertLessThanOrEqual(2, $options[RequestOptions::TIMEOUT]);
            self::assertSame('step_001', $attempt['request']->getHeaderLine('Idempotency-Key'));
        }

        self::assertNotSame($history[0]['options']['sink'], $history[1]['options']['sink']);
        self::assertLessThan($history[0]['options']['timeout'], $history[1]['options']['timeout']);
        self::assertSame((string) $history[0]['request']->getBody(), (string) $history[1]['request']->getBody());
    }

    /**
     * Empty arrays and empty objects both decode to the same PHP array in associative
     * mode. The wire document must retain the correct shape even when there are no rows.
     */
    public function testReportCollectionsRequireJsonArrays(): void
    {
        foreach (['methods', 'criteria', 'evidence', 'related_steps', 'timeline'] as $field) {
            self::assertNull(JsonDocument::decode(json_encode([$field => new stdClass()], JSON_THROW_ON_ERROR)));
            self::assertSame([$field => []], JsonDocument::decode(json_encode([$field => []], JSON_THROW_ON_ERROR)));
        }

        self::assertNull(JsonDocument::decode('{"methods":[],"risk_bands":{"0":"R0"}}'));
        self::assertNotNull(JsonDocument::decode('{"risk_bands":{"R0":0}}'));
        self::assertNull(JsonDocument::decode('{"data_quality":[]}'));

        foreach (['missing', 'unavailable', 'stale'] as $field) {
            $invalid = ['data_quality' => [$field => new stdClass()]];
            $valid = ['data_quality' => [$field => []]];
            self::assertNull(JsonDocument::decode(json_encode($invalid, JSON_THROW_ON_ERROR)));
            self::assertSame($valid, JsonDocument::decode(json_encode($valid, JSON_THROW_ON_ERROR)));
            $nested = ['related_steps' => [$invalid]];
            self::assertNull(JsonDocument::decode(json_encode($nested, JSON_THROW_ON_ERROR)));
        }

        self::assertNull(JsonDocument::decode('{"related_steps":[{"evidence":{}}]}'));
        self::assertNull(JsonDocument::decode('{"related_steps":[{"categories":{"0":"mail"}}]}'));
        self::assertNotNull(JsonDocument::decode('{"related_steps":[{"evidence":[],"categories":[]}]}'));
    }

    /**
     * A custom PSR implementation can fail while reading response metadata after it
     * supplied a body. Keep private transport details out of the public exception chain.
     */
    public function testUnreadableMetadataProducesASafeNonRetryableError(): void
    {
        $credentials = new Credentials(str_repeat('k', 48), 'https://api.example/s/'.str_repeat('a', 64), 'ru');
        $decoder = new ResponseDecoder($credentials);
        $request = new Request(Operation::EmailCheck, [], 'email_1', 'ru');

        foreach (['getStatusCode', 'getHeaderLine', 'hasHeader'] as $method) {
            $response = $this->createStub(ResponseInterface::class);
            $response->method($method)->willThrowException(new RuntimeException('private transport detail'));
            if ($method !== 'getStatusCode') {
                $response->method('getStatusCode')->willReturn(200);
            }
            if ($method === 'hasHeader') {
                $response->method('getHeaderLine')->willReturn('2.0');
            }

            try {
                $decoder->decode($request, new WireResponse($response, '{}'));
                self::fail('An unreadable response cannot authorize an operation.');
            } catch (ShieldException $failure) {
                self::assertSame('invalid_response', $failure->getMessage());
                self::assertFalse($failure->retryable);
                self::assertSame('ru', $failure->language);
                self::assertNull($failure->getPrevious());
            }
        }
    }
}

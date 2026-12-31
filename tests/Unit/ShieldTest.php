<?php

declare(strict_types=1);

use GuzzleHttp\Client as Guzzle;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use IEXExchanger\Shield\Shield;
use IEXExchanger\Shield\ShieldException;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Exercise the public client through an in-memory transport. Sharing that
 * transport between clients makes accidental connection reuse observable
 * without opening sockets or reading deployment settings.
 */
final class ShieldTest extends TestCase
{
    /**
     * Environment loading must use exactly one connection and reject lossy integer
     * conversions. The caller's settings may be discarded after initialization.
     */
    public function testConnectionSettingsAreValidatedBeforeTheFirstRequest(): void
    {
        $settings = [
            'SHIELD_API_KEY' => str_repeat('k', 48),
            'SHIELD_URL' => 'https://api.example/s/'.str_repeat('a', 64),
            'SHIELD_MODE' => 'shadow',
            'SHIELD_POLICY_VERSION' => '4',
        ];
        $client = Shield::fromEnvironment($settings);
        self::assertSame(['environment' => 'live', 'mode' => 'shadow'], $client->__debugInfo());

        $badSettings = [
            ['SHIELD_DOMAIN' => 'name@example.org'],
            ['SHIELD_ENVIRONMENT' => ''],
            ['SHIELD_LANGUAGE' => 'de'],
            ['SHIELD_MODE' => 'disabled'],
        ];

        foreach (['04', '4.5', '4e2', '4x', '0', '2147483648'] as $version) {
            $badSettings[] = ['SHIELD_POLICY_VERSION' => $version];
        }

        foreach ($settings as $name => $value) {
            $badSettings[] = [$name => ''];
        }

        foreach ($badSettings as $override) {
            try {
                Shield::fromEnvironment($override + $settings);
                self::fail('Malformed connection settings must fail at startup.');
            } catch (ShieldException $error) {
                self::assertSame('invalid_configuration', $error->getMessage());
            }
        }
    }

    /**
     * A bound site domain is a server setting. Reject mistaken mailbox addresses
     * immediately instead of deferring the error until the first customer request.
     */
    public function testInvalidSiteDomainFailsDuringConfiguration(): void
    {
        $this->expectException(ShieldException::class);
        $this->expectExceptionMessage('invalid_configuration');

        Shield::connect(str_repeat('k', 48), 'https://api.example/s/'.str_repeat('a', 64), domain: 'name@example.org');
    }

    /**
     * Settings are unnecessary for the same local calculations that a
     * connected application uses. An empty mock queue ensures the connected
     * version of each helper never sends the values supplied below.
     */
    public function testOfflineResourcesHaveNoDependencyOnAConnection(): void
    {
        $local = Shield::local();
        $connected = $this->connect('a', new Guzzle(['handler' => HandlerStack::create(new MockHandler())]));

        self::assertFalse(property_exists($local, 'exports'));
        self::assertFalse(method_exists($local->checks, 'assess'));
        self::assertFalse(method_exists($local->events, 'send'));

        foreach ([$local, $connected] as $client) {
            foreach (['checks', 'events', 'mail', 'diagnostics', 'reports', 'network', 'exchange', 'registration', 'integration', 'webhooks'] as $resource) {
                self::assertSame($client->$resource, $client->$resource);
            }

            self::assertTrue($client->checks->accepts(['email' => ['domain' => 'mail.example']]));
            self::assertFalse($client->checks->accepts(['email' => ['password' => 'private']]));
            self::assertTrue($client->events->accepts(['event_id' => 'event_one']));
            self::assertFalse($client->events->accepts(['extra' => 1]));
            self::assertSame('R0', $client->checks->band(0));
            self::assertSame(['id' => 1], $client->integration->decode('{"id":1}'));
            self::assertNull($client->integration->decode('{"id":1,"id":2}'));
            self::assertSame('google', $client->mail->providers()['gmail.com']['id']);
            self::assertSame('wait', $client->exchange->failureAction('defer', 'quota'));
            self::assertNull($client->network->publicOrigin('127.0.0.1', null, []));

            $sessions = $client->registration->session(str_repeat('s', 32), 'shop', 'signup', 'web');
            self::assertTrue($sessions->belongsTo('shop'));
            self::assertFalse($sessions->belongsTo('other'));
        }
    }

    /**
     * A one-shot screen must issue one assessment for either signal or
     * both. Omitting exchange details must preserve that absence in the
     * local document and on the wire, including when a grant denies raw
     * fields. A denial must never trigger a second submission.
     */
    #[TestWith([[], 'auth.register'])]
    #[TestWith([[
        'schema_version' => 1,
        'route_code' => 'registration',
        'registration' => ['stage' => 'signup', 'entry' => 'web'],
    ], 'auth.register'])]
    #[TestWith([['action' => 'exchange.create'], 'exchange.create'])]
    public function testScreeningSendsOneAssessmentAndHonorsTheRawGrantDecision(
        array $context,
        string $expectedAction,
    ): void {
        $mock = new MockHandler([new Response(403), new Response(403), new Response(403)]);
        $client = $this->connect('a', new Guzzle(['handler' => HandlerStack::create($mock)]));
        $attempts = [];
        $local = Shield::local()->checks;

        foreach ([['reader@example.org', null], [null, '8.8.8.8'], ['reader@example.org', '2001:4860:4860::8888']] as [$email, $ip]) {
            $prepared = $client->checks->prepareScreen(email: $email, ip: $ip, context: $context);
            self::assertSame($expectedAction, $prepared['action']);
            self::assertArrayNotHasKey('exchange', $prepared);
            self::assertTrue($local->accepts($prepared));

            try {
                $client->checks->screen(email: $email, ip: $ip, context: $context);
                self::fail('A denial must remain visible to the caller.');
            } catch (ShieldException $error) {
                self::assertSame(403, $error->status);
            }

            $request = $mock->getLastRequest();
            self::assertStringEndsWith('/v1/assess', $request->getUri()->getPath());
            $body = json_decode((string) $request->getBody(), true, flags: JSON_THROW_ON_ERROR);
            $attempts[] = $body['attempt_id'];

            self::assertSame($expectedAction, $body['action']);
            self::assertSame($context['registration'] ?? null, $body['registration'] ?? null);
            self::assertArrayNotHasKey('exchange', $body);
            self::assertSame('api', $body['channel']);
            self::assertSame(['type' => 'guest', 'session_ref' => $body['attempt_id']], $body['actor']);
            self::assertSame($body['attempt_id'], $body['flow_id']);
            self::assertSame($body['attempt_id'], $request->getHeaderLine('Idempotency-Key'));
            self::assertSame($email === null ? null : ['address' => $email], $body['email'] ?? null);
            self::assertSame($ip === null ? null : ['ip' => $ip], $body['network'] ?? null);
            self::assertEqualsWithDelta(time(), strtotime($body['occurred_at']), 5);
        }

        self::assertCount(3, array_unique($attempts));
        self::assertSame(0, $mock->count());
    }

    /**
     * PHP array elements can be aliases of mutable form variables. A
     * worker reusing those variables must leave the original job intact,
     * including its identifiers and nested measurements.
     */
    public function testPreparedAttemptOwnsReferencedFormValues(): void
    {
        $checks = $this->connect('a')->checks;
        $email = 'reader@example.org';
        $attempt = 'first';
        $count = 0;
        $input = $checks->prepareScreen(
            email: ['address' => &$email],
            context: [
                'action' => 'exchange.create',
                'attempt_id' => &$attempt,
                'exchange' => ['active_unpaid_count' => &$count],
            ],
        );
        $email = 'other@example.org';
        $attempt = 'second';
        $count = 1;

        self::assertSame('first', $input['attempt_id']);
        self::assertSame('reader@example.org', $input['email']['address']);
        self::assertSame(0, $input['exchange']['active_unpaid_count']);
    }

    /**
     * Workers cannot reconstruct lost attempt context on replay. Check
     * each required field independently and confirm the original document
     * remains the only one eligible for dispatch.
     */
    public function testIncompleteRestoredAssessmentsFailBeforeDispatch(): void
    {
        $mock = new MockHandler([new Response(403)]);
        $client = $this->connect('a', new Guzzle(['handler' => HandlerStack::create($mock)]));
        $checks = $client->checks;
        $attempt = $checks->prepareScreen(ip: '192.0.2.1');

        foreach (array_keys($attempt) as $name) {
            $broken = $attempt;
            unset($broken[$name]);

            try {
                $checks->assess($broken, 'restored');
                self::fail('Dispatched an incomplete assessment without '.$name);
            } catch (ShieldException $error) {
                self::assertSame('invalid_payload', $error->getMessage(), $name);
            }
        }

        self::assertSame(1, $mock->count());
    }

    /**
     * The persisted request body is the authority for later deliveries.
     * Explicit context must survive the preparation step and the SDK must
     * not add either original address to private signals.
     */
    public function testPreparedScreenRetainsPrivateFeaturesAcrossWorkerRetries(): void
    {
        $mock = new MockHandler([new Response(403), new Response(403)]);
        $client = $this->connect('a', new Guzzle(['handler' => HandlerStack::create($mock)]));
        $mail = $client->mail->features('reader@example.org', str_repeat('s', 32));
        $network = ['ip_ref' => str_repeat('d', 64)];
        $context = [
            'action' => 'exchange.create',
            'exchange' => ['direction_ref' => 'direction_one', 'operation_ref' => 'order_one'],
            'attempt_id' => 'order_one',
            'flow_id' => 'order_flow',
            'channel' => 'web',
            'actor' => ['type' => 'user', 'user_ref' => 'known'],
            'occurred_at' => gmdate('c'),
        ];

        $prepared = $client->checks->prepareScreen($mail, $network, $context);

        self::assertSame($context + ['email' => $mail, 'network' => $network], $prepared);
        self::assertSame(2, $mock->count());
        $bodies = [];

        for ($index = 0; $index < 2; $index++) {
            try {
                $client->checks->assess($prepared, 'reserved_key');
                self::fail('An unsuccessful assessment must remain unconfirmed.');
            } catch (ShieldException $error) {
                self::assertSame(403, $error->status);
            }

            $request = $mock->getLastRequest();
            self::assertSame('reserved_key', $request->getHeaderLine('Idempotency-Key'));
            $bodies[] = (string) $request->getBody();
        }

        self::assertSame($bodies[0], $bodies[1]);
        self::assertStringNotContainsString('reader@', $bodies[0]);
        self::assertStringNotContainsString('"ip":', $bodies[0]);
    }

    /**
     * Reject empty input and conflicting representations before opening a
     * connection. Neither a verification flag nor an empty network object
     * identifies a subject that the server could evaluate.
     */
    public function testScreeningRejectsConflictingOrMissingSignals(): void
    {
        $client = $this->connect('a', new Guzzle(['handler' => HandlerStack::create(new MockHandler())]));

        foreach ([
            [],
            ['email' => 'invalid'],
            ['ip' => 'not-an-ip'],
            ['ip' => []],
            ['email' => ['verified' => true]],
            ['email' => ['domain' => 'example.org']],
            ['ip' => '8.8.8.8', 'context' => ['action' => 'email.send']],
            ['context' => ['action' => 'exchange.create']],
            ['ip' => '8.8.8.8', 'context' => ['action' => 'exchange.create', 'exchange' => []]],
            ['ip' => '8.8.8.8', 'context' => ['action' => 'exchange.create', 'registration' => []]],
            ['ip' => '8.8.8.8', 'context' => ['actor' => ['type' => 'user']]],
            ['ip' => '8.8.8.8', 'context' => ['domain' => 'another.example']],
            ['email' => 'reader@example.org', 'context' => ['email' => ['address' => 'different@example.org']]],
            ['ip' => '8.8.8.8', 'context' => ['network' => ['ip' => '1.1.1.1']]],
            ['ip' => ['ip' => '8.8.8.8', 'ip_ref' => str_repeat('d', 64)]],
            ['ip' => '8.8.8.8', 'context' => ['attempt_id' => null]],
            ['ip' => '8.8.8.8', 'context' => ['password' => 'private']],
        ] as $arguments) {
            try {
                $client->checks->screen(...$arguments);
                self::fail('A malformed screening request must fail locally.');
            } catch (ShieldException $error) {
                self::assertSame('invalid_payload', $error->getMessage());
            }
        }
    }

    /**
     * Give the token and route a recognizable per-client marker so a request
     * built from another connection's settings cannot pass both assertions.
     */
    private function connect(string $id, ?Guzzle $http = null): Shield
    {
        return Shield::connect(
            apiKey: str_repeat($id, 48),
            baseUrl: 'https://api.example/s/'.str_repeat($id, 64),
            http: $http,
        );
    }

    /**
     * Verify that services are cached within one client and isolated across
     * clients. Inspect the actual route and credentials after an HTTP denial.
     */
    public function testShieldOwnsItsModulesAndIsolatesConnections(): void
    {
        $handler = new MockHandler([new Response(403), new Response(403)]);
        $transport = new Guzzle(['handler' => HandlerStack::create($handler)]);
        $first = $this->connect('a', $transport);
        $second = $this->connect('b', $transport);

        foreach (['checks', 'events', 'mail', 'diagnostics', 'reports', 'exports'] as $resource) {
            self::assertSame($first->$resource, $first->$resource);
            self::assertNotSame($first->$resource, $second->$resource);
        }

        foreach (['a' => $first, 'b' => $second] as $id => $client) {
            try {
                $client->reports->catalog('read_one');
                self::fail('An authorization failure cannot produce a catalog');
            } catch (ShieldException $error) {
                self::assertSame(403, $error->status);
            }
            $request = $handler->getLastRequest();
            self::assertSame('/s/'.str_repeat($id, 64).'/v1/reports/catalog', $request->getUri()->getPath());
            self::assertSame('Bearer '.str_repeat($id, 48), $request->getHeaderLine('Authorization'));
        }
    }

    /**
     * Check both diagnostic export and attempted serialization. Long-lived
     * workers must never copy connection credentials into a queued payload.
     */
    public function testConnectionDoesNotExposeSecretsInDiagnostics(): void
    {
        $client = $this->connect('a');
        self::assertStringNotContainsString(str_repeat('a', 48), var_export($client, true));
        $this->expectException(ShieldException::class);
        serialize($client);
    }

    /**
     * Even a transport that happens to throw the same exception class as
     * the SDK must not control the public error message. A retained previous
     * exception could also expose the original connection path in a trace.
     */
    public function testTransportErrorsCannotExposePrivateDetails(): void
    {
        $privateMessage = 'Failure for '.str_repeat('a', 48);
        $handler = new MockHandler([new ShieldException($privateMessage)]);
        $transport = new Guzzle(['handler' => HandlerStack::create($handler)]);
        $client = $this->connect('a', $transport);

        try {
            $client->reports->catalog('read_once');
            self::fail('The transport did not return a valid report.');
        } catch (ShieldException $error) {
            self::assertSame('transport_failed', $error->getMessage());
            self::assertNull($error->getPrevious());
            self::assertStringNotContainsString($privateMessage, $error->userMessage);
        }
    }
}

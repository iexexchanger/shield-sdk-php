<?php

declare(strict_types=1);

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use IEXExchanger\Shield\Shield;
use IEXExchanger\Shield\ShieldException;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * Exercise the public entry point without access to a project, network
 * or environment credentials. A Guzzle mock handler records only synthetic
 * requests and lets each test observe module boundaries directly.
 */
final class ModuleCompositionTest extends TestCase
{
    /**
     * A connected module may be injected into a worker independently.
     * Require stable, typed properties and ensure no offline module inherits
     * the ability to submit a command or open an authenticated connection.
     */
    public function testModuleSetsExposeExplicitReadOnlyCapabilities(): void
    {
        $connected = Shield::connect(
            apiKey: str_repeat('t', 48),
            baseUrl: 'https://api.example/s/'.str_repeat('b', 64),
        );
        $local = Shield::local();
        $remoteOnly = [
            'checks' => ['screen', 'assess', 'email', 'ip'],
            'events' => ['send'],
            'mail' => ['policy', 'acknowledge'],
            'diagnostics' => ['publish'],
            'reports' => ['summary', 'pages', 'changes'],
        ];

        self::assertTrue((new ReflectionClass(Shield::class))->getConstructor()->isPrivate());
        self::assertFalse(property_exists($local, 'exports'));

        foreach ($remoteOnly as $name => $methods) {
            foreach ($methods as $method) {
                self::assertTrue(method_exists($connected->$name, $method));
                self::assertFalse(method_exists($local->$name, $method));
            }
        }

        foreach ([$connected, $local] as $instance) {
            foreach (get_object_vars($instance) as $name => $module) {
                $property = new ReflectionProperty($instance, $name);
                self::assertTrue($property->isReadOnly());
                self::assertSame($module::class, $property->getType()->getName());
                self::assertFalse(method_exists($instance, $name));
                self::assertFalse(get_parent_class($module));
            }
        }
    }

    /**
     * Offline preparation works before provisioning a grant. With all
     * generated fields fixed, connected and offline workers produce the
     * same input. Only local validation messages use the worker language.
     */
    public function testLocalPreparationSharesTheSchemaAndKeepsItsOwnLanguage(): void
    {
        $handler = new MockHandler();
        $http = new Client(['handler' => HandlerStack::create($handler)]);
        $connected = Shield::connect(
            apiKey: str_repeat('t', 48),
            baseUrl: 'https://api.example/s/'.str_repeat('b', 64),
            language: 'ru',
            http: $http,
        );
        $local = Shield::local();

        foreach (['auth.register', 'exchange.create'] as $action) {
            $context = [
                'action' => $action,
                'attempt_id' => 'known_attempt',
                'occurred_at' => '2026-12-31T12:23:00Z',
            ];
            $input = $local->checks->prepareScreen(ip: '192.0.2.5', context: $context);
            self::assertSame($input, $connected->checks->prepareScreen(ip: '192.0.2.5', context: $context));
            self::assertArrayNotHasKey('domain', $input);
            self::assertArrayNotHasKey('policy_version', $input);
        }

        self::assertNull($handler->getLastRequest());

        foreach (['en' => $local, 'ru' => $connected] as $language => $instance) {
            try {
                $instance->checks->prepareScreen();
                self::fail('A missing visitor signal must be rejected locally.');
            } catch (ShieldException $error) {
                self::assertSame('invalid_payload', $error->getMessage());
                self::assertSame($language, $error->language);
            }
        }
    }

    /**
     * Run the environment factory through a complete Guzzle handler stack.
     * Mutate the application event during transfer to prove that matching
     * its acknowledgement uses the exact bytes already sent to Shield.
     */
    public function testGuzzleReceivesTheOriginalEventFromAnEnvironmentConnection(): void
    {
        $id = 'event_first';
        $sent = null;
        $handler = new MockHandler([
            static function (RequestInterface $request) use (&$id, &$sent): ResponseInterface {
                $sent = $request;
                $id = 'event_second';

                return new Response(
                    202,
                    ['X-Shield-Contract' => '2.0'],
                    '{"event_id":"event_first","code":"event_accepted","message":"Accepted","language":"en"}',
                );
            },
        ]);
        $http = new Client(['handler' => HandlerStack::create($handler)]);

        $shield = Shield::fromEnvironment(
            environment: [
                'SHIELD_API_KEY' => str_repeat('t', 48),
                'SHIELD_URL' => 'https://api.example/s/'.str_repeat('b', 64),
                'SHIELD_POLICY_VERSION' => '12',
                'SHIELD_MODE' => 'shadow',
                'SHIELD_ENVIRONMENT' => 'test',
                'SHIELD_DOMAIN' => 'project.example',
            ],
            http: $http,
        );
        $receipt = $shield->events->send(['event_id' => &$id, 'policy_version' => 10], 'durable_key');

        self::assertSame('event_second', $id);
        self::assertSame('event_first', $receipt->eventId);
        self::assertInstanceOf(RequestInterface::class, $sent);
        self::assertSame('durable_key', $sent->getHeaderLine('Idempotency-Key'));
        self::assertSame('test', $sent->getHeaderLine('X-Shield-Environment'));
        self::assertSame([
            'event_id' => 'event_first',
            'policy_version' => 10,
            'domain' => 'project.example',
        ], json_decode((string) $sent->getBody(), true, flags: JSON_THROW_ON_ERROR));
    }

    /**
     * An independently injected module still owns an authenticated
     * dispatcher. Serializing that module must fail before any transport
     * history or project credentials can be persisted in a queue.
     */
    public function testConnectedModuleCannotBeSerializedIndependently(): void
    {
        $shield = Shield::connect(
            apiKey: str_repeat('t', 48),
            baseUrl: 'https://api.example/s/'.str_repeat('b', 64),
        );

        $this->expectException(ShieldException::class);
        $this->expectExceptionMessage('invalid_configuration');
        serialize($shield->reports);
    }
}

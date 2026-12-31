<?php

declare(strict_types=1);

namespace IEXExchanger\Shield;

use GuzzleHttp\ClientInterface as GuzzleClient;
use IEXExchanger\Shield\Core\Configuration\Environment;
use IEXExchanger\Shield\Core\Configuration\Settings;
use IEXExchanger\Shield\Core\Http\DeliveryPipeline;
use IEXExchanger\Shield\Core\Http\GuzzleTransport;
use IEXExchanger\Shield\Core\Http\ResponseDecoder;
use IEXExchanger\Shield\Core\Protocol\Dispatcher;
use IEXExchanger\Shield\Modules\ApplicationModules;
use IEXExchanger\Shield\Modules\Checks\Checks;
use IEXExchanger\Shield\Modules\Diagnostics\Diagnostics;
use IEXExchanger\Shield\Modules\Events\Events;
use IEXExchanger\Shield\Modules\Exports\Exports;
use IEXExchanger\Shield\Modules\Mail\Mail;
use IEXExchanger\Shield\Modules\Reports\Reports;
use SensitiveParameter;

/**
 * Entry point for a server integration with one Shield project.
 *
 * Create a connection once per grant. Each module is a stable, read-only
 * property, so a worker can pass just the required module to a handler.
 * Independent connections never share a grant, a retry budget or a cursor.
 * Call local() in processes that have no permission to submit API requests.
 */
final readonly class Shield extends ApplicationModules
{
    /**
     * Assess an operation or inspect a single signal. Call screen() for
     * a one-step check or retain the prepared input for a durable retry.
     */
    public Checks $checks;

    /**
     * Report the decision the site applied and subsequent outcomes.
     * Use a stable event identifier across retries of the same fact.
     */
    public Events $events;

    /**
     * Extract recipient evidence locally and synchronize the sending
     * node's policy when the grant permits reading and acknowledging it.
     */
    public Mail $mail;

    /**
     * Review local integration measurements before publishing a bounded
     * snapshot for this connection. No background publisher starts here.
     */
    public Diagnostics $diagnostics;

    /**
     * Read historical decisions and follow the change feed. Use a
     * connection with reporting permissions for these operations.
     */
    public Reports $reports;

    /**
     * Request an asynchronous export, follow its state and download
     * verified bytes. Store each job ID alongside its original query.
     */
    public Exports $exports;

    /**
     * Bind the six connected modules to one pipeline. The remaining
     * modules receive no connection, so preparing a form, opening a local
     * journal or verifying a webhook cannot use this project's grant.
     */
    private function __construct(
        #[SensitiveParameter]
        private Settings $settings,
        ?GuzzleClient $http,
    ) {
        $transport = new GuzzleTransport($settings, $http);
        $decoder = new ResponseDecoder($settings->credentials);
        $delivery = new DeliveryPipeline($transport, $decoder);
        $dispatcher = new Dispatcher($settings, $delivery);

        $this->checks = new Checks($dispatcher);
        $this->events = new Events($dispatcher);
        $this->mail = new Mail($dispatcher);
        $this->diagnostics = new Diagnostics($dispatcher);
        $this->reports = new Reports($dispatcher);
        $this->exports = new Exports($dispatcher);

        parent::__construct();
    }

    /**
     * Create an isolated connection without sending a request. Supply
     * settings from the application server, never from a visitor's form.
     * A domain-bound grant uses the calling site's domain independently
     * of any recipient domain in a submitted assessment.
     *
     * @param string $apiKey Project credential authorized for the intended operations.
     * @param string $baseUrl Complete protected HTTPS URL without a trailing slash or /v1.
     * @param int<1, 2147483647> $policyVersion Active project policy revision.
     * @param 'enforce'|'shadow' $mode Expected decision mode in every assessment.
     * @param 'test'|'live' $environment Environment associated with the supplied grant.
     * @param string|null $domain Site domain, omitted for project-wide grants.
     * @param string|null $ca Path to the CA bundle that Guzzle must use for every attempt.
     * @param int<0, 2> $maxRetries Extra transmissions allowed after a transient failure.
     * @param int<100, 10000> $deadlineMs Total time for delivery, waits and reply validation.
     * @param 'en'|'ru'|null $language Local error and response language, English by default.
     * @param GuzzleClient|null $http Dedicated Guzzle 8 client, for example with a mock handler.
     *     Its handlers receive the protected URL and bearer token. Keep the middleware
     *     free of logging, credential mutation and retries outside the SDK deadline.
     *
     * @throws ShieldException If the connection settings are inconsistent or malformed.
     */
    public static function connect(
        #[SensitiveParameter]
        string $apiKey,
        #[SensitiveParameter]
        string $baseUrl,
        int $policyVersion = 1,
        string $mode = 'enforce',
        string $environment = 'live',
        ?string $domain = null,
        ?string $ca = null,
        int $maxRetries = 0,
        int $deadlineMs = 3000,
        ?string $language = null,
        ?GuzzleClient $http = null,
    ): self {
        $settings = new Settings(
            apiKey: $apiKey,
            baseUrl: $baseUrl,
            policyVersion: $policyVersion,
            mode: $mode,
            environment: $environment,
            domain: $domain,
            ca: $ca,
            maxRetries: $maxRetries,
            deadlineMs: $deadlineMs,
            language: $language,
        );

        return new self($settings, $http);
    }

    /**
     * Read trusted worker settings once and apply the same validation as
     * connect(). An explicit map completely replaces process variables,
     * including optional site details. This prevents a missing tenant
     * setting from falling back to a different tenant's environment.
     *
     * @param array<string, string>|null $environment Server-owned variables or null to read the process.
     *
     * @throws ShieldException If a required setting is missing or malformed.
     */
    public static function fromEnvironment(
        #[SensitiveParameter]
        ?array $environment = null,
        ?GuzzleClient $http = null,
    ): self {
        return new self(Environment::load($environment), $http);
    }

    /**
     * Use only local capabilities, such as mailbox feature extraction,
     * event validation and signature verification. This path reads no
     * environment settings and constructs no network dependencies.
     */
    public static function local(): LocalShield
    {
        return new LocalShield();
    }

    /**
     * Keep the endpoint, grant and injected HTTP history out of dumps.
     * The selected mode and environment are sufficient for diagnostics.
     *
     * @return array{environment: string, mode: string}
     */
    public function __debugInfo(): array
    {
        return $this->settings->__debugInfo();
    }

    /**
     * A queue must persist an operation and its idempotency key. Resolve
     * the connection from trusted settings inside the receiving worker.
     *
     * @throws ShieldException Whenever an authenticated instance is serialized.
     */
    public function __serialize(): array
    {
        throw new ShieldException('invalid_configuration', language: $this->settings->defaultLanguage);
    }
}

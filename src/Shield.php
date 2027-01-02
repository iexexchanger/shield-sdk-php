<?php

declare(strict_types=1);

namespace IEXExchanger\Shield;

use GuzzleHttp\ClientInterface as GuzzleClient;
use IEXExchanger\Shield\Core\Configuration\Environment;
use IEXExchanger\Shield\Core\Configuration\Settings;
use IEXExchanger\Shield\Core\Http\DeliveryPipeline;
use IEXExchanger\Shield\Core\Http\GuzzleTransport;
use IEXExchanger\Shield\Core\Http\ResponseDecoder;
use IEXExchanger\Shield\Modules\Checks\Checks;
use IEXExchanger\Shield\Modules\Reports\Reports;
use SensitiveParameter;

/**
 * Клиент одного подключения. Повторно использует транспорт и лимит времени,
 * а данные проверки и параметры шкалы получает при каждом вызове.
 */
final readonly class Shield
{
    public Checks $checks;

    public Reports $reports;

    /** Связывает модули с одной парой адреса и ключа, сохраняя изоляцию проектов. */
    private function __construct(#[SensitiveParameter] Settings $settings, ?GuzzleClient $http)
    {
        $delivery = new DeliveryPipeline(new GuzzleTransport($settings, $http), new ResponseDecoder($settings->credentials));
        $this->checks = new Checks($settings, $delivery);
        $this->reports = new Reports($settings, $delivery);
    }

    /** Создаёт клиент без обращения к сети. Границы риска задаются отдельно от подключения. */
    public static function connect(
        #[SensitiveParameter]
        string $apiKey,
        #[SensitiveParameter]
        string $baseUrl,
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

    /** Локально вычисляет признаки без передачи исходного адреса серверу. */
    public static function local(): LocalShield
    {
        return new LocalShield();
    }
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Configuration;

use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\ShieldException;
use SensitiveParameter;

/**
 * Immutable, validated connection policy shared by one set of modules.
 *
 * Distinguish a missing wire language from the default used for headers
 * and local errors. Omitting the optional field must remain reproducible
 * when a worker retries a persisted command.
 *
 * @internal
 */
final readonly class Settings
{
    public Credentials $credentials;

    public string $defaultLanguage;

    /**
     * Reject bad deployment values before allocating an HTTP handler.
     * The API token and protected endpoint are wrapped together so the
     * rest of the connection never needs the original strings.
     *
     * @throws ShieldException If a supplied value lies outside the supported contract.
     */
    public function __construct(
        #[SensitiveParameter]
        string $apiKey,
        #[SensitiveParameter]
        string $baseUrl,
        public string $environment = 'live',
        public ?string $domain = null,
        public ?string $ca = null,
        public int $maxRetries = 0,
        public int $deadlineMs = 3000,
        public ?string $language = null,
    ) {
        $this->defaultLanguage = $language ?? 'en';

        if (
            !Fields::validLanguage($this->defaultLanguage)
            || !in_array($environment, ['test', 'live'], true)
            || !Fields::inRange($maxRetries, 0, 2)
            || !Fields::inRange($deadlineMs, 100, 10_000)
            || ($domain !== null && !Fields::validDomain($domain))
            || ($ca !== null && (trim($ca) === '' || str_contains($ca, "\0")))
        ) {
            throw new ShieldException('invalid_configuration', language: $language === 'ru' ? 'ru' : 'en');
        }

        $this->credentials = new Credentials($apiKey, $baseUrl, $this->defaultLanguage);
    }

    /**
     * Resolve an optional command language without mutating the connection.
     * Invalid overrides use the established language for the local error.
     */
    public function resolveLanguage(?string $override): string
    {
        if ($override !== null && !Fields::validLanguage($override)) {
            throw new ShieldException('invalid_configuration', language: $this->defaultLanguage);
        }

        return $override ?? $this->defaultLanguage;
    }

    /**
     * Expose only the two deployment labels that are safe to include
     * in a diagnostic dump. File paths and project bindings stay private.
     *
     * @return array{environment: string}
     */
    public function __debugInfo(): array
    {
        return ['environment' => $this->environment];
    }

    /**
     * Refuse to copy a connection into background jobs or cache entries.
     * Rebuild it from application settings in the target worker.
     */
    public function __serialize(): array
    {
        throw new ShieldException('invalid_configuration', language: $this->defaultLanguage);
    }
}

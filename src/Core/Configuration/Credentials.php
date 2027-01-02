<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Configuration;

use GuzzleHttp\Psr7\Request;
use IEXExchanger\Shield\Core\Http\JsonDocument;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\ShieldException;
use Psr\Http\Message\RequestInterface;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * Bind one bearer token to its protected HTTPS endpoint. Callers can
 * prepare an authenticated operation without reading either raw value.
 *
 * @internal
 */
final readonly class Credentials
{
    private SensitiveParameterValue $token;

    private SensitiveParameterValue $endpoint;

    /**
     * Validate both parts before handing the URL to a request factory.
     * Wrapping the original values also keeps them out of exported state.
     *
     * @throws ShieldException If either part cannot be used as supplied.
     */
    public function __construct(
        #[SensitiveParameter]
        string $apiKey,
        #[SensitiveParameter]
        string $baseUrl,
        string $language,
    ) {
        if (
            preg_match('/^[\x21-\x7e]{32,256}$/D', $apiKey) !== 1
            || !self::validEndpoint($baseUrl)
        ) {
            throw new ShieldException('invalid_configuration', language: $language);
        }

        $this->token = new SensitiveParameterValue($apiKey);
        $this->endpoint = new SensitiveParameterValue($baseUrl);
    }

    /**
     * Only the generated operation selects a route. A request body or
     * reporting filter can never supply an absolute destination.
     */
    public function request(Operation $operation): RequestInterface
    {
        $url = $this->endpoint->getValue().'/v1/'.$operation->value;

        return (new Request('POST', $url))
            ->withHeader('Authorization', 'Bearer '.$this->token->getValue());
    }

    /**
     * Check decoded strings as well as property names. JSON escaping can
     * conceal a reflected route or bearer token in the raw response bytes.
     *
     * @param array<string, mixed> $document
     */
    public function reflectedBy(#[SensitiveParameter] array $document): bool
    {
        $route = substr($this->endpoint->getValue(), -64);

        return JsonDocument::reflectsCredentials($document, $this->token->getValue(), $route);
    }

    /**
     * Check the original URL before an HTTP library normalizes it. Accept the protected
     * HTTPS path only and reject ambiguous numeric hostnames or an invalid port.
     */
    private static function validEndpoint(#[\SensitiveParameter] string $baseUrl): bool
    {
        if (!preg_match('~^https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?/shield/s/[0-9a-f]{64}$~D', $baseUrl)
            || !filter_var($baseUrl, FILTER_VALIDATE_URL)) {
            return false;
        }

        $host = parse_url($baseUrl, PHP_URL_HOST);

        if (!is_string($host) || parse_url($baseUrl, PHP_URL_PORT) === 0) {
            return false;
        }
        /*
         * Several URL parsers accept shorthand or octal IPv4 addresses. Only allow a canonical
         * address so the selected host cannot change during normalization.
         */
        if (preg_match('/(?:^|\.)(?:[0-9]+|0x[0-9a-f]*)\.?$/iD', $host)) {
            return filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
        }

        return true;
    }
}

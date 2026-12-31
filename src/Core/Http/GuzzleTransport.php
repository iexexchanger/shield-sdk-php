<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Http;

use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface as GuzzleClient;
use GuzzleHttp\Handler\CurlHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Utils;
use GuzzleHttp\RequestOptions;
use IEXExchanger\Shield\Core\Configuration\Settings;
use IEXExchanger\Shield\Core\Protocol\Request;
use IEXExchanger\Shield\ShieldException;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use SensitiveParameter;
use Throwable;

/**
 * Perform exactly one exchange for a bound connection. The transport
 * allocates fresh PSR streams on every attempt and never schedules a retry.
 *
 * @internal
 */
final readonly class GuzzleTransport
{
    private GuzzleClient $http;

    /**
     * Keep Guzzle's connection pool for the lifetime of one Shield client.
     * Production requests use the synchronous cURL handler. Tests may
     * supply a Guzzle client backed by a deterministic mock handler.
     */
    public function __construct(
        #[SensitiveParameter]
        private Settings $settings,
        ?GuzzleClient $http,
    ) {
        $this->http = $http ?? new Client([
            'handler' => HandlerStack::create(new CurlHandler()),
        ]);
    }

    /**
     * Keep exceptions from Guzzle and its handlers inside the HTTP
     * boundary. Their traces may contain the grant, private URL or payload.
     * Return bounded bytes to the pipeline for independent protocol checks.
     *
     * @return WireResponse Metadata and bounded bytes from one transfer.
     *
     * @throws ShieldException On transfer failure or an invalid receipt.
     */
    public function exchange(
        #[SensitiveParameter]
        Request $prepared,
        Deadline $budget,
    ): WireResponse {
        $body = new BoundedBody($prepared->reportName !== null);

        try {
            $request = $this->buildRequest($prepared);
            $response = $this->dispatch($request, $body, $budget->timeoutSeconds());
            $data = $body->read($response->getBody(), $budget);
        } catch (Throwable) {
            if ($body->overflow) {
                throw new ShieldException('invalid_response', language: $prepared->language);
            }

            $budget->ensureOpen();

            throw new ShieldException('transport_failed', 0, true, language: $prepared->language);
        }

        $budget->ensureOpen();

        return new WireResponse($response, $data);
    }

    /**
     * Headers and body come from the same immutable operation. Middleware
     * receives a new stream at position zero even after a previous failure.
     */
    private function buildRequest(#[SensitiveParameter] Request $prepared): RequestInterface
    {
        return $this->settings->credentials->request($prepared->operation)
            ->withHeader('X-Shield-Environment', $this->settings->environment)
            ->withHeader('Accept-Language', $prepared->language)
            ->withHeader('Idempotency-Key', $prepared->key)
            ->withHeader('Content-Type', 'application/json')
            ->withBody(Utils::streamFor($prepared->body));
    }

    /**
     * Apply the remaining operation budget to both connection and transfer.
     * A redirect cannot carry the grant to another host. Passing the sink
     * here bounds the bytes written while cURL is receiving the response,
     * before any JSON decoding or attempt to match the receipt.
     */
    private function dispatch(
        #[SensitiveParameter]
        RequestInterface $request,
        BoundedBody $body,
        float $timeout,
    ): ResponseInterface {
        return $this->http->send($request, [
            RequestOptions::PROTOCOLS => ['https'],
            RequestOptions::ALLOW_REDIRECTS => false,
            RequestOptions::VERIFY => $this->settings->ca ?? true,
            RequestOptions::HTTP_ERRORS => false,
            RequestOptions::COOKIES => false,
            RequestOptions::DEBUG => false,
            RequestOptions::STREAM => false,
            RequestOptions::TIMEOUT => $timeout,
            RequestOptions::CONNECT_TIMEOUT => min(1.0, $timeout),
            RequestOptions::SINK => $body->sink(),
        ]);
    }
}

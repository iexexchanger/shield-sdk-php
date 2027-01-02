<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Protocol;

use IEXExchanger\Shield\Core\Http\JsonDocument;
use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\ShieldException;
use SensitiveParameter;

/**
 * Freeze a validated operation before opening a transport stream. The body,
 * language, relative route and idempotency key stay together across retries.
 *
 * @internal
 */
final readonly class Request
{
    private const int MAX_BODY_BYTES = 65_536;

    public string $body;

    public string $key;

    public ?string $reportName;

    /**
     * Each operation family has a stable encoding. In particular the
     * diagnostics key is derived from the exact bytes sent to Shield.
     *
     * @param array<string, mixed> $fields Payload checked by the resource.
     *
     * @throws ShieldException If encoding fails or the key or body is invalid.
     */
    public function __construct(
        public Operation $operation,
        #[SensitiveParameter]
        array $fields,
        ?string $key,
        public string $language,
    ) {
        $this->reportName = $operation->reportName();
        $this->body = JsonDocument::encode($fields, $language, JSON_UNESCAPED_SLASHES);

        if (strlen($this->body) > self::MAX_BODY_BYTES) {
            throw new ShieldException('invalid_payload', language: $language);
        }

        $key ??= 'req_'.bin2hex(random_bytes(20));
        if (!Fields::validId($key)) {
            throw new ShieldException('invalid_idempotency_key', language: $language);
        }
        $this->key = $key;
    }

    /**
     * Recover the transmitted context on demand without retaining a second
     * copy of the user's input. Only validated arrays pass the encoder, so
     * this document cannot contain application objects or PHP references.
     *
     * @return array<string, mixed> Original wire fields used to check the receipt.
     */
    public function fields(): array
    {
        return json_decode($this->body, true, flags: JSON_THROW_ON_ERROR);
    }

    /**
     * Keep the payload and operation identifier out of debug output. The
     * generated operation name is sufficient to identify the request type.
     */
    public function __debugInfo(): array
    {
        return ['operation' => $this->operation->name];
    }
}

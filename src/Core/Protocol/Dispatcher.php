<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Protocol;

use IEXExchanger\Shield\Core\Configuration\Settings;
use IEXExchanger\Shield\Core\Http\Deadline;
use IEXExchanger\Shield\Core\Http\DeliveryPipeline;
use IEXExchanger\Shield\Modules\Checks\Assessment;
use IEXExchanger\Shield\Modules\Mail\MailNodePolicy;
use IEXExchanger\Shield\ShieldException;
use SensitiveParameter;

/**
 * Bind Shield operations to a project and verify their receipts.
 *
 * Preparation runs once. Each transmission uses a fresh PSR request and
 * the original JSON bytes. Receipt validation runs outside the retry
 * loop so a rejected business result cannot cause a second submission.
 *
 * @internal
 */
final readonly class Dispatcher
{
    private RequestFactory $factory;

    /**
     * Use one request factory for this grant so every module resolves the
     * same policy revision, language and project domain. The delivery
     * pipeline only sees the finished request and its time budget.
     */
    public function __construct(
        #[SensitiveParameter]
        private Settings $settings,
        private DeliveryPipeline $delivery,
    ) {
        $this->factory = new RequestFactory($settings);
    }

    /**
     * Resolve the language for a local error before the module can
     * prepare a request. This exposes no connection credentials.
     */
    public function language(?string $override = null): string
    {
        return $this->settings->resolveLanguage($override);
    }

    /**
     * Bind the requested operation to trusted settings and verify the reply
     * against the frozen input. A successful HTTP exchange alone cannot
     * authorize the caller's action. The final deadline includes validation
     * of large snapshots and downloaded export checksums.
     *
     * @param array<string, mixed> $input Module-specific fields or report query.
     *
     * @return ($operation is Operation::Assess ? Assessment : ($operation is Operation::MailPolicy ? MailNodePolicy : array<string, mixed>))
     *
     * @throws ShieldException If preparation, delivery or receipt validation fails.
     */
    public function send(
        Operation $operation,
        #[SensitiveParameter]
        array $input,
        ?string $key = null,
        ?string $language = null,
    ): array|Assessment|MailNodePolicy {
        $request = $this->factory->prepare($operation, $input, $key, $language);
        $deadline = new Deadline(
            $this->settings->deadlineMs,
            $this->settings->maxRetries,
            $request->language,
        );

        $document = $this->delivery->deliver($request, $deadline);
        $deadline->ensureOpen();

        $result = Receipt::verify($request, $document, $this->settings);
        $deadline->ensureOpen();

        return $result;
    }

    /**
     * An application may inspect one module independently. Keep any
     * request history retained by an injected HTTP client out of the dump.
     */
    public function __debugInfo(): array
    {
        return $this->settings->__debugInfo();
    }

    /**
     * A detached module still contains an authenticated pipeline.
     * Do not persist the grant or HTTP dependencies in a background job.
     */
    public function __serialize(): array
    {
        throw new ShieldException('invalid_configuration', language: $this->language());
    }
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield;

use RuntimeException;

/**
 * Represent a technical failure independently of a protection decision. The machine
 * code is stable and userMessage comes from a local language catalog.
 */
final class ShieldException extends RuntimeException
{
    private const array MESSAGES = [
        'invalid_configuration' => [
            'Check your Shield client settings.',
            'Проверьте настройки клиента Shield.',
        ],
        'invalid_idempotency_key' => [
            'Provide a valid operation identifier.',
            'Укажите корректный идентификатор операции.',
        ],
        'invalid_payload' => [
            'The request data could not be encoded.',
            'Не удалось подготовить данные запроса.',
        ],
        'invalid_mail_input' => [
            'Check the email address and local settings.',
            'Проверьте адрес почты и локальные настройки.',
        ],
        'smtp_utf8_required' => [
            'This address requires SMTPUTF8 support.',
            'Для этого адреса требуется поддержка SMTPUTF8.',
        ],
        'transport_failed' => [
            'Could not reach the verification service.',
            'Не удалось связаться со службой проверки.',
        ],
        'deadline_exceeded' => [
            'The verification timed out.',
            'Время ожидания проверки истекло.',
        ],
        'request_failed' => [
            'The request could not be completed.',
            'Не удалось выполнить запрос.',
        ],
        'invalid_response' => [
            'The verification response could not be validated.',
            'Не удалось подтвердить результат проверки.',
        ],
        'invalid_ack' => [
            'The event receipt could not be confirmed.',
            'Не удалось подтвердить приём события.',
        ],
        'expired' => [
            'The verification result has expired.',
            'Срок действия результата проверки истёк.',
        ],
        '401' => ['Check your client credentials.', 'Проверьте данные доступа клиента.'],
        '403' => ['This operation is not permitted.', 'У вас нет доступа к этой операции.'],
        '409' => [
            'The request conflicts with a previous operation.',
            'Запрос конфликтует с предыдущей операцией.',
        ],
        '429' => [
            'The request limit was reached. Check the project quota.',
            'Достигнут лимит запросов. Проверьте квоту проекта.',
        ],
        'http_429' => ['The service declined the request.', 'Сервис отклонил запрос.'],
        'local_budget' => [
            'The local check budget was reached.',
            'Достигнут локальный лимит проверок.',
        ],
        'rate_limited' => [
            'Wait before retrying this request.',
            'Подождите перед повтором этого запроса.',
        ],
        '503' => ['The service is temporarily unavailable.', 'Сервис временно недоступен.'],
    ];

    public readonly string $userMessage;

    private readonly ?string $problem;

    /**
     * Use the HTTP status to select an actionable message. Retry permission is determined
     * independently from the protocol response.
     */
    public function __construct(
        string $reason,
        public readonly int $status = 0,
        public readonly bool $retryable = false,
        public readonly int $retryAfterMs = 0,
        public readonly string $language = 'en',
        #[\SensitiveParameter]
        mixed $problem = null,
        private readonly bool $priorOutcomeUnknown = false,
    ) {
        parent::__construct($reason);
        /*
         * An intermediary may echo request details in an error document. Store only the small
         * set of recognized recovery codes.
         */
        $this->problem = in_array($problem, [
            'busy', 'unavailable', 'commit_unknown', 'capacity_exceeded', 'rate_limited', 'policy_changed', 'quota_exhausted',
        ], true) ? $problem : null;
        $key = $reason;

        if ($reason === 'request_failed') {
            $key = match (true) {
                $status === 429 && $retryable => 'rate_limited',
                $status === 429 && !$this->quotaExhausted() => 'http_429',
                $status >= 500 => 503,
                in_array($status, [401, 403, 409, 429], true) => $status,
                default => $reason,
            };
        }

        $messages = self::MESSAGES[$key] ?? self::MESSAGES['invalid_response'];
        $this->userMessage = $messages[$language === 'ru' ? 1 : 0];
    }

    /**
     * Pause the entire project only when Shield explicitly reports a depleted quota. A
     * generic rate limit can originate from an intermediary.
     */
    public function quotaExhausted(): bool
    {
        return $this->status === 429 && !$this->retryable && $this->problem === 'quota_exhausted';
    }

    /**
     * Categorize the failure for a private operations log. An HTTP 429 is independent of a
     * business decision to limit one action.
     */
    public function transportCategory(): string
    {
        return match (true) {
            $this->uncertainCommit() => 'reconcile',
            $this->status === 429 && $this->getMessage() === 'local_budget' => 'local_budget',
            $this->quotaExhausted() => 'quota_exhausted',
            $this->status === 429 => 'http_429',
            $this->status >= 500 || $this->retryable => 'unavailable',
            default => 'rejected',
        };
    }

    /**
     * Return a safe pending state only when the operation has a recovery path. A technical
     * failure cannot imply successful authorization.
     */
    public function pendingStatus(): string
    {
        return match ($this->transportCategory()) {
            'local_budget', 'quota_exhausted' => 'quota_exhausted',
            default => $this->retryable ? 'deferred' : 'unavailable',
        };
    }

    /**
     * Detect cases where the remote operation may already have committed. Retrying must
     * use the same key and payload.
     */
    public function uncertainCommit(): bool
    {
        return $this->recoveryAction() === 'reconcile';
    }

    /**
     * Preserve the last HTTP status and backoff when an earlier send may have
     * committed. A rejected retry cannot establish what happened to that send.
     * Only the verified receipt for this key can resolve the operation.
     *
     * @internal Called by the delivery pipeline for the same request only.
     */
    public function afterUnconfirmedAttempt(): self
    {
        return new self(
            $this->getMessage(),
            $this->status,
            $this->retryable,
            $this->retryAfterMs,
            $this->language,
            $this->problem,
            priorOutcomeUnknown: true,
        );
    }

    /**
     * Select the recovery action without granting permission to proceed. Resolve an
     * ambiguous commit before creating another operation.
     *
     * @return 'deny'|'refresh'|'wait'|'reconcile'
     */
    public function recoveryAction(?string $policy = null): string
    {
        if ($this->priorOutcomeUnknown) {
            return 'reconcile';
        }

        if ($this->status === 409 && $this->problem === 'policy_changed') {
            return 'refresh';
        }

        $temporary = match ($this->status) {
            503 => in_array($this->problem, ['unavailable', 'busy'], true),
            429 => in_array($this->problem, ['capacity_exceeded', 'rate_limited'], true),
            default => false,
        };
        if ($temporary) {
            return $policy === 'defer' && $this->retryable ? 'wait' : 'deny';
        }

        if ($this->status >= 400 && $this->status < 500) {
            return 'deny';
        }

        if (
            $this->status >= 500
            || in_array($this->getMessage(), [
                'transport_failed', 'deadline_exceeded', 'invalid_response', 'invalid_ack', 'expired',
                'context_mismatch', 'invalid_expiration',
            ], true)
        ) {
            return 'reconcile';
        }

        return 'deny';
    }
}

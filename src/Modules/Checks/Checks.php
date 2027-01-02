<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Core\Configuration\Settings;
use IEXExchanger\Shield\Core\Http\Deadline;
use IEXExchanger\Shield\Core\Http\DeliveryPipeline;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Core\Protocol\Request;
use IEXExchanger\Shield\ShieldException;
use SensitiveParameter;

/** Принимает независимые проверки без создания сессий или бизнес-операций. */
final readonly class Checks
{
    /** Привязывает бюджет времени и адрес сервера к одному подключению. */
    public function __construct(private Settings $settings, private DeliveryPipeline $delivery)
    {
    }

    /**
     * Объединяет переданные наблюдения в один запрос. Пустые блоки не создаются.
     *
     * @param string|array<string,mixed>|null $email Адрес или локальные признаки.
     * @param string|array<string,mixed>|null $ip IP или его псевдоним.
     * @param array<string,mixed> $context Необязательные метки, поведение и шкала.
     */
    public function screen(
        #[SensitiveParameter]
        string|array|null $email = null,
        #[SensitiveParameter]
        string|array|null $ip = null,
        array $context = [],
        ?string $key = null,
        ?string $language = null,
        ?string $label = null
    ): Assessment {
        if (array_key_exists('email', $context) || array_key_exists('network', $context) || ($label !== null && array_key_exists('label', $context))) {
            throw new ShieldException('invalid_payload');
        }
        if ($label !== null) {
            $context['label'] = $label;
        }
        if ($email !== null) {
            $context['email'] = is_string($email) ? ['address' => $email] : $email;
        }
        if ($ip !== null) {
            $context['network'] = is_string($ip) ? ['ip' => $ip] : $ip;
        }

        return $this->assess($context, $key, $language);
    }

    /**
     * Отправляет только предоставленные данные. Для повторов между процессами
     * вызывающий код передаёт ранее сохранённый ключ и неизменный запрос.
     *
     * @param array<string,mixed> $input Документ с измерениями и настройками.
     */
    public function assess(#[SensitiveParameter] array $input, ?string $key = null, ?string $language = null): Assessment
    {
        return $this->submit(Operation::Assess, $input, $key, $language);
    }

    /**
     * Проверяет почту с независимым правом и разовыми настройками оценки.
     *
     * @param array<string,mixed> $email Исходный адрес либо домен и признаки ящика.
     * @param array<string,mixed> $context Метка, отметки и настройки риска.
     */
    public function email(#[SensitiveParameter] array $email, ?string $key = null, array $context = []): Assessment
    {
        return $this->submit(Operation::EmailCheck, $this->metadata($context) + ['email' => $email], $key, null);
    }

    /**
     * Передаёт IP или псевдоним для подсчёта частоты с отдельным правом.
     *
     * @param string|array<string,mixed> $ip Адрес либо блок сетевых наблюдений.
     * @param array<string,mixed> $context Метка, отметки и настройки риска.
     */
    public function ip(#[SensitiveParameter] string|array $ip, ?string $key = null, array $context = []): Assessment
    {
        $network = is_string($ip) ? ['ip' => $ip] : $ip;

        return $this->submit(Operation::IPCheck, $this->metadata($context) + ['network' => $network], $key, null);
    }

    /**
     * Не допускает передачу второго источника по узкому праву.
     *
     * @param array<string,mixed> $context Параметры одной проверки.
     *
     * @return array<string,mixed>
     */
    private function metadata(array $context): array
    {
        if (array_diff(array_keys($context), ['label', 'marks', 'risk_settings']) !== []) {
            throw new ShieldException('invalid_payload', language: $this->settings->defaultLanguage);
        }

        return $context;
    }

    /**
     * Проверяет неизменяемое тело до отправки и сопоставляет отчёт после передачи.
     *
     * @param array<string,mixed> $fields Параметры проверки без служебного домена.
     */
    private function submit(Operation $operation, #[SensitiveParameter] array $fields, ?string $key, ?string $language): Assessment
    {
        $lang = $this->settings->resolveLanguage($language);
        if (!Input::valid($fields)) {
            throw new ShieldException('invalid_payload', language: $lang);
        }
        if ($this->settings->domain !== null) {
            $fields['domain'] = $this->settings->domain;
        }
        $request = new Request($operation, $fields, $key, $lang);
        $deadline = new Deadline($this->settings->deadlineMs, $this->settings->maxRetries, $lang);
        $body = $this->delivery->deliver($request, $deadline);
        $result = Assessment::parse($body, $request->fields(), $lang);
        $deadline->ensureOpen();

        return $result;
    }
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\ShieldException;
use SensitiveParameter;

/**
 * Подготавливает данные для одиночной или пакетной проверки без подключения.
 * Пропускает только отсутствующие блоки. Нулевые веса и отрицательные
 * наблюдения отличаются от отсутствующих измерений.
 */
final readonly class AssessmentInput
{
    /** @var array<string,mixed> Документ без реквизитов подключения. */
    private array $fields;

    /**
     * Проверяет совместимость наблюдений до помещения в очередь.
     *
     * @param array{address:string}|array{domain:string,address_ref?:string,generated_name_signal?:'low'|'high'|'unknown'}|null $email Адрес или локальные признаки.
     * @param array{ip:string,session_ref?:string}|array{ip_ref:string,session_ref?:string}|null $network IP или псевдоним с необязательной привязкой сеанса.
     * @param array{automated?:bool,previous_attempts?:int,session_age_seconds?:int,form_duration_ms?:int}|null $behavior Измерения сайта.
     * @param string|null $label Машинный ключ из справочника меток.
     * @param string|null $subjectRef Устойчивый псевдоним для подсчёта уникальных участников.
     * @param list<string>|null $marks Дополнительные отметки отчёта.
     * @param array{thresholds?:list<int>,band_names?:list<string>,levels?:list<array{name:string,min:int}>,weights?:array<string,int>}|null $riskSettings Разовые настройки оценки в рамках тарифа.
     *
     * @throws ShieldException При неполных, неоднозначных или недопустимых данных.
     */
    public function __construct(
        #[SensitiveParameter]
        ?array $email = null,
        #[SensitiveParameter]
        ?array $network = null,
        #[SensitiveParameter]
        ?array $behavior = null,
        ?string $label = null,
        #[SensitiveParameter]
        ?string $subjectRef = null,
        #[SensitiveParameter]
        ?array $marks = null,
        ?array $riskSettings = null,
    ) {
        $this->fields = array_filter([
            'email' => $email,
            'network' => $network,
            'behavior' => $behavior,
            'label' => $label,
            'subject_ref' => $subjectRef,
            'marks' => $marks,
            'risk_settings' => $riskSettings,
        ], static fn (mixed $value): bool => $value !== null);

        if (!Input::valid($this->fields)) {
            throw new ShieldException('invalid_payload');
        }
    }

    /**
     * Возвращает приватные данные для отправки. Не записывайте их в журнал.
     *
     * @return array<string,mixed>
     */
    public function toArray(): array
    {
        return $this->fields;
    }

    /**
     * Ограничивает отладочный вывод названиями полей.
     *
     * @return array{fields:list<string>}
     */
    public function __debugInfo(): array
    {
        return ['fields' => array_keys($this->fields)];
    }
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use Generator;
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
     * @param array<string,mixed>|AssessmentInput $input Документ с измерениями и настройками.
     */
    public function assess(#[SensitiveParameter] array|AssessmentInput $input, ?string $key = null, ?string $language = null): Assessment
    {
        return $this->submit(Operation::Assess, $input instanceof AssessmentInput ? $input->toArray() : $input, $key, $language);
    }

    /**
     * Читает источник по одному пакету без сетевых вызовов. Для повтора
     * сохраните идентификатор импорта, порядок строк и размер пакета.
     *
     * @param iterable<array<string,mixed>|AssessmentInput> $source Документы для assess.
     * @param string $importId Уникальный идентификатор неизменяемого набора.
     * @param int $size Максимум строк в пакете, от 1 до 32.
     *
     * @return Generator<int,array{key:string,items:list<array<string,mixed>>}>
     *
     * @throws ShieldException При неверных параметрах или некорректной строке.
     */
    public function batches(#[SensitiveParameter] iterable $source, string $importId, int $size = 8): Generator
    {
        if ($size < 1 || $size > 32 || !preg_match('/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,51}$/D', $importId)) {
            throw new ShieldException('invalid_payload', language: $this->settings->defaultLanguage);
        }

        $prefix = 'stream_'.$importId.'_';
        $index = 0;
        $items = [];

        foreach ($source as $row) {
            if ($row instanceof AssessmentInput) {
                $row = $row->toArray();
            }
            if (!is_array($row) || !Input::valid($row)) {
                throw new ShieldException('invalid_payload', language: $this->settings->defaultLanguage);
            }
            $items[] = $row;
            if (count($items) === $size) {
                yield ['key' => $prefix.$index++, 'items' => $items];
                $items = [];
            }
        }

        if ($items !== []) {
            yield ['key' => $prefix.$index, 'items' => $items];
        }
    }

    /**
     * Получает оплаченные строки в исходном порядке. После прерванной
     * обработки сохраняйте массив и ключ до подтверждения всех ответов.
     *
     * @param list<array<string,mixed>|AssessmentInput> $items От 1 до 32 независимых проверок.
     * @param string $key Постоянный ключ одного пакета для отправки и получения.
     * @param string|null $language Язык пояснений этого запроса.
     *
     * @return list<Assessment>
     */
    public function batch(#[SensitiveParameter] array $items, string $key, ?string $language = null): array
    {
        $lang = $this->settings->resolveLanguage($language);
        [$body, $sent, $deadline] = $this->packet(Operation::AssessBatch, $items, $key, $lang);
        $reports = $body['reports'] ?? null;
        if (count($body) !== 2 || !is_array($reports) || !array_is_list($reports) || count($reports) !== count($sent)) {
            throw new ShieldException('invalid_response', language: $lang);
        }
        $result = [];
        $seen = [];

        foreach ($reports as $index => $report) {
            if (!is_array($report) || !is_string($report['assessment_id'] ?? null) || isset($seen[$report['assessment_id']])) {
                throw new ShieldException('invalid_response', language: $lang);
            }
            $seen[$report['assessment_id']] = true;
            $result[] = Assessment::parse($report, $sent[$index], $lang);
        }
        $deadline->ensureOpen();

        return $result;
    }

    /**
     * Отправляет пакет на фоновую обработку. Для получения итогов
     * вызовите batch с теми же данными и тем же ключом идемпотентности.
     *
     * @param list<array<string,mixed>|AssessmentInput> $items От 1 до 32 независимых проверок.
     * @param string $key Постоянный ключ одного пакета для отправки и получения.
     * @param string|null $language Язык пояснений этого запроса.
     *
     * @return array{job_id:string,count:int}
     */
    public function submitBatch(#[SensitiveParameter] array $items, string $key, ?string $language = null): array
    {
        $lang = $this->settings->resolveLanguage($language);
        [$body, $sent, $deadline] = $this->packet(Operation::AssessAsync, $items, $key, $lang);
        if (count($body) !== 3 || ($body['count'] ?? null) !== count($sent) || !is_string($body['job_id'] ?? null) || !preg_match('/^job_[a-f0-9]{32}$/D', $body['job_id'])) {
            throw new ShieldException('invalid_response', language: $lang);
        }
        $deadline->ensureOpen();

        return ['job_id' => $body['job_id'], 'count' => count($sent)];
    }

    /**
     * До сетевого вызова проверяет каждую строку и привязывает её к домену.
     *
     * @param array<mixed> $items
     *
     * @return array{array<string,mixed>,list<array<string,mixed>>,Deadline}
     */
    private function packet(Operation $operation, #[SensitiveParameter] array $items, string $key, string $lang): array
    {
        if (!array_is_list($items) || $items === [] || count($items) > 32) {
            throw new ShieldException('invalid_payload', language: $lang);
        }
        $rows = [];

        foreach ($items as $row) {
            if ($row instanceof AssessmentInput) {
                $row = $row->toArray();
            }
            if (!is_array($row) || !Input::valid($row)) {
                throw new ShieldException('invalid_payload', language: $lang);
            }
            if ($this->settings->domain !== null) {
                $row['domain'] = $this->settings->domain;
            }
            $rows[] = $row;
        }
        $request = new Request($operation, ['items' => $rows], $key, $lang);
        $deadline = new Deadline($this->settings->deadlineMs, $this->settings->maxRetries, $lang);

        $body = $this->delivery->deliver($request, $deadline);
        if (($body['language'] ?? null) !== $lang) {
            throw new ShieldException('invalid_response', language: $lang);
        }

        return [$body, $rows, $deadline];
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
        if (array_diff(array_keys($context), ['label', 'marks', 'risk_settings', 'subject_ref']) !== []) {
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

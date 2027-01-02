<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use IEXExchanger\Shield\Core\Configuration\Settings;
use IEXExchanger\Shield\Core\Http\Deadline;
use IEXExchanger\Shield\Core\Http\DeliveryPipeline;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Core\Protocol\Request;
use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\ShieldException;

/** Читает статистику расхода с отдельным правом отчётов. */
final readonly class Reports
{
    /** Подключение и время повтора общие для всех методов клиента. */
    public function __construct(private Settings $settings, private DeliveryPipeline $delivery)
    {
    }

    /**
     * Запрашивает расход за интервал от включительной до исключительной границы.
     *
     * @param array{from:string,to:string} $query Интервал в RFC 3339.
     *
     * @return array<string,mixed> Снимок расхода.
     */
    public function usage(array $query, ?string $key = null): array
    {
        $lang = $this->settings->defaultLanguage;
        $from = self::instant($query['from'] ?? null);
        $to = self::instant($query['to'] ?? null);
        if (count($query) !== 2 || $from === null || $to === null || $from >= $to
            || $to > [$from[0] + 90 * 86400, $from[1]]) {
            throw new ShieldException('invalid_payload', language: $lang);
        }

        $request = new Request(Operation::ReportsUsage, $query, $key, $lang);
        $deadline = new Deadline($this->settings->deadlineMs, $this->settings->maxRetries, $lang);
        $body = $this->delivery->deliver($request, $deadline);
        $asOf = self::instant($body['as_of'] ?? null);
        $until = self::instant($body['data_until'] ?? null);
        if (($body['schema_version'] ?? null) !== 'reports-1' || ($body['language'] ?? null) !== $lang
            || ($body['accuracy'] ?? null) !== 'exact'
            || !Fields::validText($body['snapshot_id'] ?? null) || strlen($body['snapshot_id']) > 80
            || $asOf === null || $until !== min($asOf, $to)
            || !Fields::counters($body, ['units', 'receipts'])
            || !array_key_exists('reported_retries', $body)
            || ($body['reported_retries'] !== null && !Fields::validCounter($body['reported_retries']))
            || !self::validBalance($body['balance'] ?? null, $asOf[0])) {
            throw new ShieldException('invalid_response', language: $lang);
        }
        $deadline->ensureOpen();

        return $body;
    }

    /**
     * Сравнивает границы в UTC с точностью протокола. DateTimeImmutable
     * отбрасывает последние три знака наносекундной части.
     *
     * @return array{int,int}|null Секунды от эпохи и наносекунды внутри секунды.
     */
    private static function instant(mixed $value): ?array
    {
        $time = Fields::instant($value);
        if ($time === null || !is_string($value)) {
            return null;
        }
        preg_match('/\.(\d+)/', $value, $parts);

        return [$time->getTimestamp(), (int) str_pad($parts[1] ?? '', 9, '0')];
    }

    /** Расход относится к моменту снимка, даже если повтор пришёл на следующий день. */
    private static function validWindow(mixed $period, int $reset): bool
    {
        if (!is_array($period) || !Fields::inRange($period['quota'] ?? null, 0, 1_000_000_000)
            || !Fields::validCounter($period['used'] ?? null) || !array_key_exists('available', $period)) {
            return false;
        }

        $remaining = $period['quota'] === 0 ? null : max(0, $period['quota'] - $period['used']);

        return $period['available'] === $remaining && self::instant($period['resets_at'] ?? null) === [$reset, 0];
    }

    /**
     * Оба периода отсутствуют у отдельных подключений и в старых снимках.
     * Полночь и следующий понедельник вычисляем в UTC независимо от часового пояса PHP.
     *
     * @param array<array-key,mixed> $balance Данные всего проекта либо только признак общего пакета.
     */
    private static function validWindows(array $balance, int $captured): bool
    {
        if (!array_key_exists('daily', $balance) && !array_key_exists('weekly', $balance)) {
            return true;
        }

        $day = (int) floor($captured / 86400) * 86400;
        $monday = $day + (8 - (int) gmdate('N', $captured)) * 86400;
        $daily = $balance['daily'] ?? null;
        $weekly = $balance['weekly'] ?? null;

        return Fields::validCounter($balance['available'] ?? null)
            && is_array($daily) && is_array($weekly)
            && self::validWindow($daily, $day + 86400) && self::validWindow($weekly, $monday)
            && $weekly['used'] >= $daily['used'];
    }

    /** У отдельного подключения остаток общего пакета может быть скрыт. */
    private static function validBalance(mixed $balance, int $captured): bool
    {
        return is_array($balance) && is_bool($balance['shared'] ?? null)
            && array_key_exists('available', $balance)
            && self::validWindows($balance, $captured)
            && ($balance['available'] === null || Fields::validCounter($balance['available']))
            && Fields::optional($balance, ['quota', 'per_minute'], Fields::validCounter(...))
            && Fields::optional($balance, ['license_package'], is_bool(...))
            && Fields::optional($balance, ['access_until'], static fn (mixed $time): bool => Fields::instant($time) !== null);
    }
}

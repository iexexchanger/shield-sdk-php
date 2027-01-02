<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Core\Validation\Fields;

/** Проверяет форму запроса до передачи данных за пределы приложения. */
final class Input
{
    private const array LEVEL_TYPES = ['low', 'medium', 'high', 'critical'];

    private const string TAG = '/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/D';

    /** Принимает от одной до шести различных возрастающих целых границ от 1 до 100.
     *
     * @phpstan-assert-if-true list<int> $values
     */
    public static function thresholds(mixed $values): bool
    {
        if (!is_array($values) || !array_is_list($values) || $values === [] || count($values) > 6) {
            return false;
        }
        $previous = 0;

        foreach ($values as $value) {
            if (!Fields::inRange($value, $previous + 1, 100)) {
                return false;
            }
            $previous = $value;
        }

        return true;
    }

    /** Сверяет подписи со шкалой, включая нулевой диапазон. */
    public static function names(mixed $values, int $expected): bool
    {
        if (!is_array($values) || !array_is_list($values) || count($values) !== $expected) {
            return false;
        }
        $seen = [];

        foreach ($values as $name) {
            if (!is_string($name) || trim($name) !== $name || !preg_match('/\A[\p{L}\p{N}][\p{L}\p{N} ._-]{0,31}\z/u', $name)) {
                return false;
            }
            $key = mb_strtolower($name, 'UTF-8');
            if (isset($seen[$key])) {
                return false;
            }
            $seen[$key] = true;
        }

        return true;
    }

    /**
     * Проверяет типы API и возрастающие границы. Пропустить можно только critical.
     *
     * @phpstan-assert-if-true list<array{name:'low'|'medium'|'high'|'critical',min:int}> $values
     */
    public static function levels(mixed $values): bool
    {
        if (!is_array($values) || !array_is_list($values) || !in_array(count($values), [3, 4], true)) {
            return false;
        }
        $last = -1;

        foreach ($values as $i => $item) {
            if (!is_array($item) || count($item) !== 2 || ($item['name'] ?? null) !== self::LEVEL_TYPES[$i] || !is_int($item['min'] ?? null) ||
                ($i === 0 && $item['min'] !== 0) || $item['min'] <= $last || $item['min'] > 100) {
                return false;
            }
            $last = $item['min'];
        }

        return true;
    }

    /** Отклоняет неизвестные имена и значения за пределами шкалы, включая числовые строки. */
    private static function settings(mixed $settings): bool
    {
        if (!is_array($settings) || $settings === [] || array_diff(array_keys($settings), ['thresholds', 'weights', 'levels', 'band_names']) !== []) {
            return false;
        }
        if (array_key_exists('thresholds', $settings) && !self::thresholds($settings['thresholds'])) {
            return false;
        }
        if (array_key_exists('band_names', $settings) && (!isset($settings['thresholds']) || !self::names($settings['band_names'], count($settings['thresholds']) + 1))) {
            return false;
        }
        if (array_key_exists('levels', $settings) && !self::levels($settings['levels'])) {
            return false;
        }
        if (array_key_exists('weights', $settings)) {
            if (!is_array($settings['weights']) || $settings['weights'] === []) {
                return false;
            }

            foreach ($settings['weights'] as $id => $weight) {
                if (!in_array($id, AnalysisFields::SIGNALS, true) || !Fields::inRange($weight, 0, $id === 'trusted_network_history' ? 0 : 100)) {
                    return false;
                }
            }
        }

        return true;
    }

    /**
     * Каждый присутствующий блок должен содержать проверяемое значение.
     *
     * @param array<string,mixed> $input Недоверенные поля приложения.
     */
    public static function valid(array $input): bool
    {
        if (!isset($input['email']) && !isset($input['network']) && !isset($input['behavior'])) {
            return false;
        }

        foreach ($input as $name => $value) {
            $valid = match ($name) {
                'label' => is_string($value) && preg_match(self::TAG, $value) === 1,
                'marks' => is_array($value) && array_is_list($value) && count($value) > 0 && count($value) <= 12 && array_all($value, static fn (mixed $v): bool => is_string($v) && preg_match(self::TAG, $v) === 1) && count(array_unique($value)) === count($value),
                'risk_settings' => self::settings($value),
                'email' => is_array($value) && self::mail($value),
                'subject_ref' => Fields::validDigest($value),
                'network' => is_array($value) && count($value) === (array_key_exists('session_ref', $value) ? 2 : 1)
                    && Fields::optional($value, ['session_ref'], Fields::validDigest(...)) && (Fields::validDigest($value['ip_ref'] ?? null) || (is_string($value['ip'] ?? null) && filter_var($value['ip'], FILTER_VALIDATE_IP) !== false)),
                'behavior' => is_array($value) && $value !== [] && array_all($value, static fn (mixed $v, mixed $k): bool => match ($k) {
                    'automated' => is_bool($v),
                    'previous_attempts' => Fields::inRange($v, 0, 1000000),
                    'session_age_seconds' => Fields::inRange($v, 0, 31536000),
                    'form_duration_ms' => Fields::inRange($v, 0, 86400000),
                    default => false,
                }),
                default => false,
            };
            if (!$valid) {
                return false;
            }
        }

        return true;
    }

    /**
     * Проверяет взаимоисключающие способы передачи почты, оставляя
     * окончательную нормализацию адресов системному анализатору.
     *
     * @param array<array-key,mixed> $mail Полученные признаки почты.
     */
    private static function mail(array $mail): bool
    {
        if (isset($mail['address'])) {
            return count($mail) === 1 && is_string($mail['address']) && preg_match('/^[^@\s]+@[^@\s]+$/Du', $mail['address']) === 1;
        }

        return Fields::validDomain($mail['domain'] ?? null)
            && array_diff(array_keys($mail), ['domain', 'address_ref', 'generated_name_signal']) === []
            && (!array_key_exists('address_ref', $mail) || Fields::validDigest($mail['address_ref']))
            && (!array_key_exists('generated_name_signal', $mail) || in_array($mail['generated_name_signal'], ['high', 'low', 'unknown'], true));
    }
}

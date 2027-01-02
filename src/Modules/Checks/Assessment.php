<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\ShieldException;
use JsonSerializable;

/** Неизменяемый отчёт одной проверки с фактической шкалой и источниками весов. */
final readonly class Assessment implements JsonSerializable
{
    private const array SOURCES = ['system', 'project', 'rule', 'admin', 'request'];

    /**
     * Создаёт представление только после сверки измерений и метаданных.
     *
     * @param array<string,mixed> $document Проверенный полный документ для журнала.
     * @param array<string,mixed>|null $network Подтверждённые сетевые признаки без исходных идентификаторов.
     * @param array{block_required:bool,reasons:list<string>}|null $enforcement Обязательные причины ограничения.
     * @param list<int> $thresholds Нижние границы уровней.
     * @param 'low'|'medium'|'high'|'critical'|null $level Тип риска, определённый итоговым баллом. При отсутствии оценки возвращается null.
     * @param list<array<string,mixed>> $checks Подробные наблюдения.
     * @param array{source:'project'|'rule', match:'allow'|'deny'|'none', domain_allowed:bool, level_allowed:?bool}|null $domainPolicy Сопоставление с настройками владельца без раскрытия списка адресов.
     */
    private function __construct(private array $document, public string $id, public ?int $score, public ?int $percent, public ?string $level, public ?string $bandName, public ?string $band, public string $status, public ?string $label, public ?string $labelName, public ?string $ruleName, public array $thresholds, public array $checks, public ?array $domainPolicy, public ?array $network, public ?array $enforcement)
    {
    }

    /**
     * Сопоставляет необязательные отметки и индивидуальные пороги с запросом,
     * проверяет шкалу и не допускает интерпретацию отсутствующих данных как нуля.
     *
     * @param array<string,mixed> $body Полученный документ.
     * @param array<string,mixed> $sent Точные поля переданного запроса.
     *
     * @throws ShieldException При несогласованных данных.
     */
    public static function parse(array $body, array $sent, string $language): self
    {
        $invalid = new ShieldException('invalid_response', language: $language);
        $source = $body['thresholds_source'] ?? null;
        $settings = $sent['risk_settings'] ?? [];
        $thresholds = $body['thresholds'] ?? null;
        $levels = $body['levels'] ?? null;
        $origin = $body['levels_source'] ?? null;
        $names = $body['band_names'] ?? null;
        $id = $body['assessment_id'] ?? null;
        $checks = $body['checks'] ?? null;
        $policy = $body['domain_policy'] ?? null;
        if (array_key_exists('domain_policy', $body) && (
            !isset($sent['email']) || !is_array($policy) || count($policy) !== 4
            || !in_array($policy['source'] ?? null, ['project', 'rule'], true)
            || ($policy['source'] === 'rule' && !isset($body['rule_name']))
            || !in_array($policy['match'] ?? null, ['allow', 'deny', 'none'], true)
            || !is_bool($policy['domain_allowed'] ?? null)
            || ($policy['match'] !== 'none' && $policy['domain_allowed'] !== ($policy['match'] === 'allow'))
            || !array_key_exists('level_allowed', $policy)
            || ($policy['level_allowed'] !== null && (!is_bool($policy['level_allowed']) || !isset($body['risk_level'])))
        )) {
            throw $invalid;
        }
        if (!is_string($id) || !preg_match('/^as_[0-9a-f]{32}$/D', $id)
            || Fields::instant($body['evaluated_at'] ?? null) === null
            || ($body['language'] ?? null) !== $language
            || ((array_key_exists('label_name', $body) || array_key_exists('rule_name', $body))
                && (!isset($sent['label']) || !Input::names([$body['label_name'] ?? null], 1) || !Input::names([$body['rule_name'] ?? null], 1)))
            || array_key_exists('label', $body) !== isset($sent['label'])
            || array_key_exists('marks', $body) !== isset($sent['marks'])
            || ($body['label'] ?? null) !== ($sent['label'] ?? null)
            || ($body['marks'] ?? null) !== ($sent['marks'] ?? null)
            || !is_array($settings) || !is_array($thresholds) || !Input::thresholds($thresholds)
            || !Input::levels($levels) || !in_array($origin, self::SOURCES, true)
            || ($origin === 'request') !== isset($settings['levels'])
            || ($origin === 'request' && $levels != $settings['levels'])
            || !is_array($names) || !Input::names($names, count($thresholds) + 1)
            || ($source === 'request' && $names !== ($settings['band_names'] ?? array_map(static fn (int $n): string => 'R'.$n, range(0, count($thresholds)))))
            || !in_array($source, self::SOURCES, true)
            || ($source === 'request') !== isset($settings['thresholds'])
            || ($source === 'request' && $thresholds !== $settings['thresholds'])
            || ($body['scale_version'] ?? null) !== ($source === 'system' ? 'bands-1' : 'custom-1')
            || !Fields::validText($body['rules_version'] ?? null)
            || !in_array($body['confidence'] ?? null, ['low', 'medium', 'high'], true)
            || !Fields::validList($body['categories'] ?? null, Fields::validText(...))
            || count(array_unique($body['categories'])) !== count($body['categories'])
            || !is_array($checks) || !array_is_list($checks) || $checks === []
            || array_diff(array_keys($body), AnalysisFields::REPORT_FIELDS) !== []
            || array_diff(['risk', 'risk_score', 'risk_band', 'risk_level', 'risk_percent', 'risk_band_name', 'assessment_status'], array_keys($body)) !== []) {
            throw $invalid;
        }
        $measured = false;
        $incomplete = false;
        $total = 0;
        $seen = [];
        $reasons = [];

        foreach ($checks as $check) {
            if (!is_array($check) || !Fields::validText($check['id'] ?? null) || isset($seen[$check['id']]) || array_diff(array_keys($check), AnalysisFields::CHECK_FIELDS) !== []
                || !in_array($check['status'] ?? null, ['passed', 'matched', 'unavailable', 'missing', 'not_applicable'], true)
                || !Fields::validText($check['source'] ?? null) || !Fields::validText($check['message'] ?? null) || !Fields::validText($check['reason'] ?? null)
                || (array_key_exists('value', $check) && !Fields::validCounter($check['value']))
                || !Fields::optional($check, ['window_seconds'], static fn (mixed $seconds): bool => Fields::inRange($seconds, 1, 86400))
                || !Fields::optional($check, ['source_updated_at'], static fn (mixed $time): bool => Fields::instant($time) !== null)
                || !Fields::optional($check, ['source_version', 'suggested_domain'], Fields::validText(...))
                || !Fields::inRange($check['threshold'] ?? null, 1, 1_000_000) || !Fields::inRange($check['weight'] ?? null, 0, 100)
                || !in_array($check['points'] ?? null, [0, $check['weight']], true) || !in_array($check['weight_source'] ?? null, self::SOURCES, true)
                || ($check['status'] !== 'matched' && $check['points'] !== 0)) {
                throw $invalid;
            }
            $observed = in_array($check['status'], ['passed', 'matched'], true);
            if ($observed !== isset($check['value'])) {
                throw $invalid;
            }
            $measured = $measured || ($observed && ($check['source'] !== 'history' || $check['value'] !== 0));
            $incomplete = $incomplete || in_array($check['status'], ['missing', 'unavailable'], true);
            $total += $check['points'];
            $seen[$check['id']] = true;
            if ($check['status'] === 'matched') {
                $reasons[] = $check['id'];
            }
            if (array_key_exists('signal_level', $check)) {
                $expected = null;

                foreach ($levels as $candidate) {
                    if ($candidate['min'] <= $check['weight']) {
                        $expected = $candidate['name'];
                    }
                }
                if ($check['status'] !== 'matched' || $check['signal_level'] !== $expected) {
                    throw $invalid;
                }
            }
            $override = $settings['weights'][strtolower($check['id'])] ?? null;
            if (($override !== null) !== ($check['weight_source'] === 'request') || ($override !== null && $override !== $check['weight'])) {
                throw $invalid;
            }
        }
        if (($body['reasons'] ?? null) !== $reasons
            || (array_key_exists('network', $body) && (!isset($sent['network']) || !ReportContext::network($body['network'])))
            || (array_key_exists('enforcement', $body) && !ReportContext::enforcement($body['enforcement'], $policy, $reasons))) {
            throw $invalid;
        }
        $parts = $body['risk'];
        $score = $body['risk_score'];
        $band = $body['risk_band'];
        $status = $body['assessment_status'];
        if (!$measured) {
            if ($status !== 'not_assessed' || $score !== null || $band !== null || $parts !== null) {
                throw $invalid;
            }
        } elseif ($status !== ($incomplete ? 'partial' : 'complete') || !is_int($score) || !is_string($band) || !is_array($parts) || count($parts) !== 4
            || array_diff(['email', 'network', 'behavior', 'history'], array_keys($parts)) !== []
            || !array_all($parts, static fn (mixed $part): bool => Fields::inRange($part, 0, 100))
            || $total !== array_sum($parts) || $score !== min(100, $total) || $band !== 'R'.count(array_filter($thresholds, static fn (int $start): bool => $score >= $start))) {
            throw $invalid;
        }

        $level = null;
        $bandName = null;
        if ($score !== null && $band !== null) {
            foreach ($levels as $item) {
                if ($score >= $item['min']) {
                    $level = $item['name'];
                }
            }
            $bandName = $names[(int)substr($band, 1)];
        }
        if ($body['risk_level'] !== $level || $body['risk_percent'] !== $score || $body['risk_band_name'] !== $bandName) {
            throw $invalid;
        }

        return new self($body, $id, $score, $score, $level, $bandName, $band, $status, $body['label'] ?? null, $body['label_name'] ?? null, $body['rule_name'] ?? null, $thresholds, $checks, $policy, $body['network'] ?? null, $body['enforcement'] ?? null);
    }

    /**
     * Возвращает полный отчёт, включая метки, категории, детализацию баллов и версии.
     *
     * @return array<string,mixed>
     */
    public function jsonSerialize(): array
    {
        return $this->document;
    }
}

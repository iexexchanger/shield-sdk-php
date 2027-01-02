<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Core\Validation\Fields;

/** Проверяет дополнительные разделы квитанции до передачи приложению. */
final class ReportContext
{
    /** Неизвестное покрытие источника сохраняет null, адреса не входят в отчёт. */
    public static function network(mixed $value): bool
    {
        $flags = ['vpn', 'tor', 'proxy', 'hosting', 'residential_proxy'];
        if (!is_array($value) || array_diff(array_keys($value), [...$flags, 'status', 'connection_type', 'provider', 'asn', 'version', 'reputation']) !== []
            || !in_array($value['status'] ?? null, ['available', 'unknown', 'stale', 'partial', 'unavailable'], true)
            || !in_array($value['connection_type'] ?? null, ['residential', 'mobile', 'corporate', 'commercial_vpn', 'free_vpn', 'corporate_vpn', 'public_proxy', 'residential_proxy', 'tor', 'hosting', 'datacenter', 'cloud', 'privacy_relay', 'unknown'], true)
            || !Fields::optional($value, ['version'], Fields::validText(...))) {
            return false;
        }

        foreach ($flags as $key) {
            if (!array_key_exists($key, $value) || ($value[$key] !== null && !is_bool($value[$key]))) {
                return false;
            }
        }
        if (array_key_exists('provider', $value)) {
            $provider = $value['provider'];
            if (!is_array($provider) || count($provider) !== 3 || !Fields::validText($provider['id'] ?? null) || !Fields::validText($provider['name'] ?? null)
                || !in_array($provider['confidence'] ?? null, ['low', 'medium', 'high'], true)) {
                return false;
            }
        }
        if (array_key_exists('asn', $value)) {
            $asn = $value['asn'];
            if (!is_array($asn) || count($asn) !== 3 || !Fields::inRange($asn['number'] ?? null, 1, 4294967295)
                || !is_string($asn['country'] ?? null) || !preg_match('/\A(?:[A-Z]{2})?\z/', $asn['country'])
                || !is_string($asn['organization'] ?? null) || strlen($asn['organization']) > 512) {
                return false;
            }
        }
        $rep = $value['reputation'] ?? null;
        if (!is_array($rep) || array_diff(array_keys($rep), ['abuse_score', 'status', 'scopes']) !== []
            || !in_array($rep['status'] ?? null, ['unknown', 'good', 'mixed', 'bad'], true)
            || !array_key_exists('abuse_score', $rep)
            || ($rep['status'] === 'unknown' ? $rep['abuse_score'] !== null : !Fields::inRange($rep['abuse_score'], 0, 100))) {
            return false;
        }

        return !array_key_exists('scopes', $rep) || (is_array($rep['scopes']) && array_diff(array_keys($rep['scopes']), ['ip', 'subnet', 'vpn', 'asn', 'project']) === []
            && array_all($rep['scopes'], static fn (mixed $score): bool => Fields::inRange($score, 0, 100)));
    }

    /**
     * Исключает противоречие между запретом и его основаниями.
     *
     * @param array<string,mixed>|null $policy
     * @param list<string> $matched
     */
    public static function enforcement(mixed $value, ?array $policy, array $matched): bool
    {
        if (!is_array($value) || count($value) !== 2 || !Fields::validList($value['reasons'] ?? null, Fields::validText(...))) {
            return false;
        }
        $reasons = $value['reasons'];
        $domain = ($policy['domain_allowed'] ?? true) === false ? (($policy['match'] ?? null) === 'deny' ? 'DOMAIN_DENIED' : 'DOMAIN_NOT_ALLOWED') : null;
        $level = ($policy['level_allowed'] ?? null) === false;

        return ($value['block_required'] ?? null) === ($reasons !== []) && count(array_unique($reasons)) === count($reasons)
            && ($domain === null || in_array($domain, $reasons, true)) && $level === in_array('RISK_LEVEL_NOT_ALLOWED', $reasons, true)
            && array_diff($reasons, [...$matched, $domain, 'RISK_LEVEL_NOT_ALLOWED', 'WINDOW_CLOSED', 'WINDOW_LIMIT_REACHED', 'WINDOW_SUBJECT_REQUIRED']) === [];
    }
}

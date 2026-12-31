<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Core\Validation\Fields;

/**
 * Check the provider registry result independently of network observations. A mail
 * provider can be identified even when the network provider is unknown.
 *
 * @internal
 */
final class NetworkEvidence
{
    private const array NETWORK_FIELDS = [
        'source', 'category', 'observed_at', 'status', 'source_version', 'confidence',
    ];

    private const array OBSERVATION_STATES = ['missing', 'unavailable', 'detected', 'not_detected'];

    /**
     * Validate provider information independently of the per-source observations. Either
     * section can be absent, including when no provider lookup ran. A malformed section
     * invalidates the report even if the other section is complete.
     *
     * @param array<string, mixed> $report
     */
    public static function accepts(array $report): bool
    {
        if (!self::validInfrastructure($report)) {
            return false;
        }

        return !array_key_exists('network_evidence', $report)
            || Fields::validList($report['network_evidence'], self::validObservation(...));
    }

    /**
     * Ensure that each observation identifies its source and measurement time.
     * Version and confidence are optional for feeds that do not publish them.
     */
    private static function validObservation(mixed $record): bool
    {
        if (!is_array($record) || array_diff(array_keys($record), self::NETWORK_FIELDS)) {
            return false;
        }

        return is_string($record['source'] ?? null)
            && is_string($record['category'] ?? null)
            && Fields::instant($record['observed_at'] ?? null) !== null
            && in_array($record['status'] ?? null, self::OBSERVATION_STATES, true)
            && Fields::optional($record, ['confidence'], CheckResultValidator::validConfidence(...))
            && Fields::optional($record, ['source_version'], is_string(...));
    }

    /**
     * Require a network provider identifier exactly when the registry reports a match.
     * Validate optional mail providers independently and reject duplicate rule identifiers
     * so each matched rule contributes at most once.
     *
     * @param array<string, mixed> $report
     */
    private static function validInfrastructure(array $report): bool
    {
        if (!array_key_exists('infrastructure', $report)) {
            return true;
        }

        $data = $report['infrastructure'];
        $fields = [
            'revision',
            'status',
            'network',
            'mail',
            'rules',
            'disposable',
            'technical',
            'wildcard',
            'suspect',
        ];
        $states = ['matched', 'unlisted', 'conflict', 'unknown', 'unavailable'];

        if (!is_array($data) || array_diff(array_keys($data), $fields)
            || !is_string($data['revision'] ?? null) || !preg_match('/^[A-Za-z0-9_-]{1,64}$/D', $data['revision'])
            || !in_array($data['status'] ?? null, $states, true)
            || ($data['status'] === 'matched') !== array_key_exists('network', $data)) {
            return false;
        }

        $flags = ['disposable', 'technical', 'wildcard', 'suspect'];

        if (!Fields::optional($data, $flags, is_bool(...))) {
            return false;
        }

        $rules = array_key_exists('rules', $data) ? $data['rules'] : [];

        if (!is_array($rules) || !array_is_list($rules) || count($rules) > 128) {
            return false;
        }

        $providers = array_intersect_key($data, ['network' => true, 'mail' => true]);

        foreach (array_merge($rules, $providers) as $id) {
            if (!is_string($id) || !preg_match('/^[a-z][a-z0-9_-]{0,47}$/D', $id)) {
                return false;
            }
        }

        return count(array_unique($rules)) === count($rules);
    }
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

use IEXExchanger\Shield\Core\Validation\Fields;

/**
 * Verify model predictions without converting an abstention into a zero probability. The
 * rules engine can still return a decision when no model ran.
 *
 * @internal
 */
final class ModelEvidence
{
    private const array ABSTENTION_REASONS = ['required_input', 'missing_inputs', 'new_channel'];

    /**
     * A response may omit model information entirely. A declared abstention
     * excludes a prediction, even when the probability would have been zero.
     * The server may apply a canary prediction only while enforcing policy.
     * A shadow prediction is always evidence, never an intervention.
     *
     * @param array<string, mixed> $report
     */
    public static function accepts(array $report): bool
    {
        if (array_key_exists('model_abstention', $report)) {
            return !array_key_exists('model', $report)
                && in_array($report['model_abstention'], self::ABSTENTION_REASONS, true);
        }

        if (!array_key_exists('model', $report)) {
            return true;
        }

        $model = $report['model'];
        if (!self::validPrediction($model)) {
            return false;
        }

        return !$model['applied']
            || ($model['mode'] === 'canary' && ($report['mode'] ?? null) === 'enforce');
    }

    /**
     * Require a model version, numeric probability between zero and one, rollout mode and
     * boolean application flag. When supplied, the baseline must be a known rule decision so
     * reviewers can compare it to the outcome after prediction.
     */
    private static function validPrediction(mixed $model): bool
    {
        if (!is_array($model) || !Fields::validText($model['version'] ?? null)) {
            return false;
        }

        if (array_key_exists('rule_decision', $model)) {
            $baseline = $model['rule_decision'];

            if (!is_string($baseline) || Decision::tryFrom($baseline) === null) {
                return false;
            }
        }

        $probability = $model['probability'] ?? null;

        return in_array($model['mode'] ?? null, ['shadow', 'canary'], true)
            && is_bool($model['applied'] ?? null)
            && (is_int($probability) || is_float($probability))
            && $probability >= 0
            && $probability <= 1;
    }
}

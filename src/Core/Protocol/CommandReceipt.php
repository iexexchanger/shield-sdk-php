<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Protocol;

use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Modules\Checks\CheckResultValidator;
use IEXExchanger\Shield\Modules\Checks\MailEvidence;

/**
 * Ensure each response belongs to the operation that requested it. Verify shared receipt
 * fields here before the service interprets its own response.
 *
 * @internal
 */
final class CommandReceipt
{
    /**
     * Events acknowledge a write. Other operations must identify the project
     * policy and include the individual checks used in the response.
     *
     * @param array<string, mixed> $result
     */
    public static function accepts(Operation $operation, array $result, string $language, int $policyVersion): bool
    {
        if (
            ($result['language'] ?? null) !== $language
            || !Fields::validText($result['message'] ?? null)
        ) {
            return false;
        }

        if ($operation === Operation::Event) {
            return true;
        }

        if (
            ($result['policy_version'] ?? null) !== $policyVersion
            || !CheckResultValidator::accepts($result['checks'] ?? null)
        ) {
            return false;
        }

        return $operation === Operation::Assess || self::validSignal($result);
    }

    /**
     * Single-signal receipts have their own check identifier and timestamp.
     * They cannot be used as permission to commit a protected operation.
     *
     * @param array<string, mixed> $result
     */
    private static function validSignal(array $result): bool
    {
        return Fields::validId($result['check_id'] ?? null)
            && Fields::instant($result['checked_at'] ?? null) !== null
            && MailEvidence::accepts($result, inspection: true);
    }
}

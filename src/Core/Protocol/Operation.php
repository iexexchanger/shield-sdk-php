<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Protocol;

/**
 * Generated from the Shield OpenAPI contract by tools/sdk-contract.mjs.
 * Each value is relative to the versioned connection URL.
 *
 * @internal
 */
enum Operation: string
{
    case Assess = 'assess';
    case EmailCheck = 'email/check';
    case IPCheck = 'ip/check';
    case ReportsUsage = 'reports/usage';
    case AssessBatch = 'assess/batch';
    case AssessAsync = 'assess/async';

    /**
     * A report's relative name selects the query and snapshot validators.
     * Keep nested export routes intact and use null for non-report commands.
     */
    public function reportName(): ?string
    {
        $prefix = 'reports/';

        return str_starts_with($this->value, $prefix)
            ? substr($this->value, strlen($prefix))
            : null;
    }

    /**
     * Each operation accepts exactly one success status. Receiving a different
     * 2xx response leaves the outcome unconfirmed and requires reconciliation.
     */
    public function successStatus(): int
    {
        return match ($this) {
            self::Assess => 200,
            self::EmailCheck => 200,
            self::IPCheck => 200,
            self::ReportsUsage => 200,
            self::AssessBatch => 200,
            self::AssessAsync => 202,
        };
    }
}

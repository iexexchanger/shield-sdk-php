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
    case Event = 'events';
    case SubmitSiteDiagnostics = 'diagnostics';
    case MailPolicy = 'mail/policy';
    case AcknowledgeMailPolicy = 'mail/policy/ack';
    case ReportsCatalog = 'reports/catalog';
    case ReportsSummary = 'reports/summary';
    case ReportsTimeseries = 'reports/timeseries';
    case ReportsBreakdown = 'reports/breakdown';
    case ReportsAttempts = 'reports/attempts';
    case ReportsAssessment = 'reports/assessment';
    case ReportsCampaigns = 'reports/campaigns';
    case ReportsCampaign = 'reports/campaign';
    case ReportsRegistrations = 'reports/registrations';
    case ReportsMail = 'reports/mail';
    case ReportsNetwork = 'reports/network';
    case ReportsExchange = 'reports/exchange';
    case ReportsCoverage = 'reports/coverage';
    case ReportsEffectiveness = 'reports/effectiveness';
    case ReportsUsage = 'reports/usage';
    case ReportsChanges = 'reports/changes';
    case ReportsExportsCreate = 'reports/exports/create';
    case ReportsExportsStatus = 'reports/exports/status';
    case ReportsExportsDownload = 'reports/exports/download';
    case ReportsExportsCancel = 'reports/exports/cancel';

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
            self::Event => 202,
            self::SubmitSiteDiagnostics => 202,
            self::MailPolicy => 200,
            self::AcknowledgeMailPolicy => 200,
            self::ReportsCatalog => 200,
            self::ReportsSummary => 200,
            self::ReportsTimeseries => 200,
            self::ReportsBreakdown => 200,
            self::ReportsAttempts => 200,
            self::ReportsAssessment => 200,
            self::ReportsCampaigns => 200,
            self::ReportsCampaign => 200,
            self::ReportsRegistrations => 200,
            self::ReportsMail => 200,
            self::ReportsNetwork => 200,
            self::ReportsExchange => 200,
            self::ReportsCoverage => 200,
            self::ReportsEffectiveness => 200,
            self::ReportsUsage => 200,
            self::ReportsChanges => 200,
            self::ReportsExportsCreate => 200,
            self::ReportsExportsStatus => 200,
            self::ReportsExportsDownload => 200,
            self::ReportsExportsCancel => 200,
        };
    }
}

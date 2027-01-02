<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

/** Допустимые поля запросов и отчётов. Сформированы из OpenAPI. @internal */
final class AnalysisFields
{
    public const array SIGNALS = [
        'domain_no_mail',
        'disposable_email',
        'generated_email',
        'technical_mail',
        'wildcard_mail',
        'suspect_mail',
        'phishing_domain',
        'mail_domain_typo',
        'tor',
        'proxy',
        'vpn',
        'hosting',
        'behavior_anomaly',
        'automation',
        'email_burst',
        'ip_burst',
        'ip_distinct_mail',
        'mail_distinct_ip',
    ];

    public const array REPORT_FIELDS = [
        'assessment_id',
        'evaluated_at',
        'assessment_status',
        'risk_score',
        'risk_band',
        'risk',
        'language',
        'confidence',
        'scale_version',
        'rules_version',
        'thresholds',
        'thresholds_source',
        'categories',
        'reasons',
        'checks',
        'label',
        'marks',
        'band_names',
        'levels',
        'risk_percent',
        'risk_level',
        'risk_band_name',
        'levels_source',
        'domain_policy',
        'label_name',
        'rule_name',
    ];

    public const array CHECK_FIELDS = [
        'id',
        'status',
        'threshold',
        'weight',
        'weight_source',
        'points',
        'source',
        'reason',
        'message',
        'source_version',
        'source_updated_at',
        'window_seconds',
        'suggested_domain',
        'value',
        'signal_level',
    ];
}

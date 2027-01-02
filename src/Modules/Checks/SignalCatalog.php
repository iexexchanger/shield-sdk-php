<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks;

/** Системные значения из каталога Shield. Фактические параметры берите из отчёта. */
final class SignalCatalog
{
    public const array DEFAULTS = [
        'tor' => ['threshold' => 1, 'weight' => 20],
        'proxy' => ['threshold' => 1, 'weight' => 20],
        'vpn' => ['threshold' => 1, 'weight' => 20],
        'hosting' => ['threshold' => 1, 'weight' => 20],
        'domain_no_mail' => ['threshold' => 1, 'weight' => 75],
        'disposable_email' => ['threshold' => 1, 'weight' => 35],
        'generated_email' => ['threshold' => 1, 'weight' => 20],
        'technical_mail' => ['threshold' => 1, 'weight' => 30],
        'wildcard_mail' => ['threshold' => 1, 'weight' => 30],
        'suspect_mail' => ['threshold' => 1, 'weight' => 20],
        'phishing_domain' => ['threshold' => 1, 'weight' => 50],
        'mail_domain_typo' => ['threshold' => 1, 'weight' => 10],
        'vpn_abuse_history' => ['threshold' => 70, 'weight' => 35],
        'rapid_ip_rotation' => ['threshold' => 4, 'weight' => 25],
        'rapid_asn_rotation' => ['threshold' => 3, 'weight' => 35],
        'session_network_change' => ['threshold' => 1, 'weight' => 10],
        'network_abuse_spike' => ['threshold' => 5, 'weight' => 35],
        'ip_reputation' => ['threshold' => 70, 'weight' => 55],
        'subnet_reputation' => ['threshold' => 75, 'weight' => 25],
        'network_automation' => ['threshold' => 8, 'weight' => 30],
        'trusted_network_history' => ['threshold' => 5, 'weight' => 0],
        'network_residential' => ['threshold' => 1, 'weight' => 0],
        'network_mobile' => ['threshold' => 1, 'weight' => 0],
        'network_corporate' => ['threshold' => 1, 'weight' => 0],
        'network_commercial_vpn' => ['threshold' => 1, 'weight' => 0],
        'network_free_vpn' => ['threshold' => 1, 'weight' => 0],
        'network_corporate_vpn' => ['threshold' => 1, 'weight' => 0],
        'network_public_proxy' => ['threshold' => 1, 'weight' => 0],
        'network_residential_proxy' => ['threshold' => 1, 'weight' => 0],
        'network_datacenter' => ['threshold' => 1, 'weight' => 0],
        'network_cloud' => ['threshold' => 1, 'weight' => 0],
        'network_privacy_relay' => ['threshold' => 1, 'weight' => 0],
        'domain_denied' => ['threshold' => 1, 'weight' => 100],
        'domain_not_allowed' => ['threshold' => 1, 'weight' => 95],
        'behavior_anomaly' => ['threshold' => 3, 'weight' => 45],
        'automation' => ['threshold' => 1, 'weight' => 20],
        'email_burst' => ['threshold' => 3, 'weight' => 45],
        'ip_burst' => ['threshold' => 20, 'weight' => 30],
        'ip_distinct_mail' => ['threshold' => 8, 'weight' => 45],
        'mail_distinct_ip' => ['threshold' => 5, 'weight' => 45],
    ];
}

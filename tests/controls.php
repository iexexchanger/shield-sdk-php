<?php

declare(strict_types=1);

use IEXExchanger\Shield\Modules\Diagnostics\Diagnostics;
use IEXExchanger\Shield\Modules\Registration\PrivilegePolicy;
use IEXExchanger\Shield\Shield;

require_once __DIR__.'/../vendor/autoload.php';

/*
 * Share the diagnostics contract with TypeScript. Anchor observations to the last
 * complete hour so results remain independent of wall time.
 */
$end = intdiv(time(), 3600) * 3600;
$data = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/site-diagnostics-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);
$data['period_start'] = gmdate('Y-m-d\TH:i:s\Z', $end - 3600);
$data['period_end'] = gmdate('Y-m-d\TH:i:s\Z', $end);
$check = Shield::local()->diagnostics->inspect($data);
if ($check['status'] !== 'attention' || $check['issues'][0] !== ['reason' => 'ignored_decisions', 'affected' => 4]
    || $check['last_closed_hour'] !== $data['period_end'] || $check['attempts'] !== 40) {
    throw new LogicException('Пропущено расхождение фактического применения решений');
}

/*
 * A receipt may correspond to a send outside the selected window. Report it separately
 * even if this interval contains no sends.
 */
$unmatched = $data;
$unmatched['mail'] = array_fill_keys(Diagnostics::MAIL, 0);
$unmatched['mail']['sender_dns'] = 'unknown';
$unmatched['mail']['quarantined'] = 3;
$review = Shield::local()->diagnostics->inspect($unmatched);
if (!in_array(['reason' => 'mail_quarantined', 'affected' => 3], $review['issues'], true)) {
    throw new LogicException('Потеряны несопоставленные почтовые квитанции');
}

foreach ([
    fn (): array => Shield::local()->diagnostics->inspect($data + ['key' => 'private']),
    fn (): PrivilegePolicy => new PrivilegePolicy('visit', 'team', 60),
    fn (): PrivilegePolicy => new PrivilegePolicy('trial', 'team', 29),
    fn (): PrivilegePolicy => new PrivilegePolicy('trial', 'team', 86401),
    fn (): PrivilegePolicy => new PrivilegePolicy('bonus', "team\n", 300),
    fn (): PrivilegePolicy => new PrivilegePolicy('trial', 'team', 1800, 'allow'),
] as $invalid) {
    try {
        $invalid();
    } catch (InvalidArgumentException) {
        continue;
    }

    throw new LogicException('Принята недопустимая политика или сводка');
}
$policy = new PrivilegePolicy('reserve', 'team', 600, 'review', true);
if ($policy->route(0, false, false) !== 'owner_required'
    || $policy->route(59, true, false) !== 'check'
    || $policy->route(60, true, true) !== 'failure_review'
    || $policy->route(600, true, false) !== 'deadline_review'
    || (new PrivilegePolicy('trial'))->route(60, false, true) !== 'retry') {
    throw new LogicException('Истечение срока или сбой не должно открывать право');
}

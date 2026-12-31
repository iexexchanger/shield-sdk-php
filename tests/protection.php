<?php

declare(strict_types=1);

use IEXExchanger\Shield\Modules\Checks\Decision;
use IEXExchanger\Shield\Modules\Checks\EvidenceValidator;
use IEXExchanger\Shield\Modules\Checks\Result\EnforcementMode;
use IEXExchanger\Shield\Modules\Checks\Result\Verdict;

require __DIR__.'/../vendor/autoload.php';

/*
 * Automated recommendations may be visible without enforcement. Validate both the
 * suggested decision and the action taken.
 */
$cases = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/protection-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);
$report = $cases['report'];
if (!EvidenceValidator::accepts($report)) {
    throw new LogicException('Не принят корректный ответ');
}

foreach ($cases['badReport'] as $fields) {
    if (EvidenceValidator::accepts([...$report, ...$fields])) {
        throw new LogicException('Принята подмена контекста');
    }
}

foreach ($cases['badMeasure'] as $fields) {
    $changed = [...$report['protection'], ...$fields];
    if (EvidenceValidator::accepts([...$report, 'protection' => $changed])) {
        throw new LogicException('Принята некорректная мера');
    }
}

/*
 * A queued response may expire before consumption. Recheck the decision when the
 * application is about to commit.
 */
$now = new DateTimeImmutable('2026-01-01T00:00:00+00:00');
$expires = $now->modify('+1 minute');
$shadow = new Verdict(Decision::Block, EnforcementMode::Shadow, $now, $expires, null, null);
if (!$shadow->permits($now) || $shadow->permits($expires) || EnforcementMode::tryFrom('other') !== null) {
    throw new LogicException('Недействительный отчёт допущен к исполнению');
}

/*
 * Exercise the same scalar types and ranges as the other SDK. Boundary cases must not
 * change after JSON encoding.
 */
$series = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/mail-series-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);
if (!EvidenceValidator::accepts([...$report, 'mail_wave' => $series['series']])) {
    throw new LogicException('Отклонена корректная серия');
}
$empty = $series['empty'];
$partial = [...$empty, ...$series['partial']];
if (!EvidenceValidator::accepts([...$report, 'mail_wave' => $empty])
    || !EvidenceValidator::accepts([...$report, 'mail_wave' => $partial])
    || EvidenceValidator::accepts([...$report, 'mail_wave' => [...$partial, 'seconds' => 0]])
    || EvidenceValidator::accepts([...$report, 'mail_wave' => [...$empty, 'scope' => 'domain']])) {
    throw new LogicException('Ошибочная трактовка пустого или неполного окна');
}

foreach ($series['invalid'] as $patch) {
    if (EvidenceValidator::accepts([...$report, 'mail_wave' => [...$series['series'], ...$patch]])) {
        throw new LogicException('Приняты неверные поля серии');
    }
}

/*
 * After confirmation the next step must advance. A new verification loop would prevent
 * completion for a legitimate user.
 */
$next = $series['continuation'];
$linked = $next;
unset($linked['mail_wave']);
$linked['protection']['reason'] = 'COORDINATED_SERIES';
$linked['campaign_reasons'] = ['REGISTRATION_CORROBORATED'];
if (!EvidenceValidator::accepts($linked)
    || EvidenceValidator::accepts([...$linked, 'campaign_reasons' => ['REGISTRATION_SURGE']])) {
    throw new LogicException('Всплеск нельзя принять за подтверждённую связь');
}
$repeat = [...$next, 'decision' => 'verify_email'];
$repeat['protection']['proposed'] = 'verify_email';
$repeat['mail_wave']['proposed'] = 'verify_email';
if (!EvidenceValidator::accepts($next) || EvidenceValidator::accepts($repeat)
    || EvidenceValidator::accepts([...$next, 'mail_wave' => $series['series']])
    || EvidenceValidator::accepts([...$next, 'step' => 'after_review'])) {
    throw new LogicException('Неверная реакция после подтверждения почты');
}

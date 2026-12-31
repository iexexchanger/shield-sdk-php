<?php

declare(strict_types=1);

use IEXExchanger\Shield\Core\Protocol\CommandSchema;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Modules\Checks\EvidenceValidator;
use IEXExchanger\Shield\Modules\Integration\ActionProfile;
use IEXExchanger\Shield\Modules\Integration\Envelope;
use IEXExchanger\Shield\Shield;

require __DIR__.'/../vendor/autoload.php';

$contract = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/integration-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);

foreach ($contract['routes'] as $action => $codes) {
    foreach ($codes as $code) {
        $assessment = Envelope::assessment([
            'action' => $action,
            'email' => ['domain' => 'unit.example', 'address_ref' => 'recipient'],
        ], $code);
        if (!CommandSchema::accepts(Operation::Assess, $assessment)
            || ($assessment['sdk_version'] ?? null) !== 'php_1_0_0'
            || !EvidenceValidator::accepts($assessment)
            || EvidenceValidator::accepts(['route_code' => 'secret'] + $assessment)
            || EvidenceValidator::accepts(['schema_version' => 2] + $assessment)) {
            throw new LogicException('Маршрут и версия должны согласовываться с действием в обоих направлениях');
        }
    }
}

$event = Envelope::event($contract['event'], 'registration', 'app', 3, 'backend', str_repeat('a', 64));
$summary = Envelope::event($contract['summary'], 'registration', 'app', 4);
if (!CommandSchema::accepts(Operation::Event, $event) || !CommandSchema::accepts(Operation::Event, $summary)
    || $event['event_id'] !== $contract['event']['event_id'] || $event['sequence'] !== 3
    || $summary['schema_version'] !== 1 || $summary['event_source'] !== 'backend'
    || CommandSchema::accepts(Operation::Event, ['attempt_id' => 'hidden'] + $summary)
    || CommandSchema::accepts(Operation::Event, ['window' => $summary['window']] + $event)) {
    throw new LogicException('Отчёт очереди и событие должны проверяться раздельно');
}

foreach ($contract['invalid'] as $bad) {
    if (CommandSchema::accepts(Operation::Event, $bad + $event)) {
        throw new LogicException('Пропущены недопустимые метаданные '.array_key_first($bad));
    }
}

foreach ($contract['invalidWindow'] as $bad) {
    if (CommandSchema::accepts(Operation::Event, ['window' => $bad + $summary['window']] + $summary)) {
        throw new LogicException('Пропущено нарушение счётчиков '.array_key_first($bad));
    }
}
unset($event['stream_ref']);
if (CommandSchema::accepts(Operation::Event, $event)) {
    throw new LogicException('Без источника порядковый номер неоднозначен');
}

/*
 * Exercise the supported route matrix against common SDK fixtures. Optional
 * integration metadata must agree with the operation.
 */
$profiles = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/action-profiles-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);

foreach ($profiles as $name => [$action, $route]) {
    $input = [
        'attempt_id' => 'attempt',
        'action' => $action,
        'channel' => 'web',
        'flow_id' => 'flow',
        'occurred_at' => gmdate('c'),
        'actor' => ['type' => 'guest', 'session_ref' => 'session'],
    ];
    if ($action === 'exchange.create') {
        $input['exchange'] = ['direction_ref' => 'pair', 'operation_ref' => 'order', 'active_unpaid_count' => 0];
    } else {
        $input['email'] = ['address_ref' => 'blind', 'domain' => 'unit.example'];
    }
    $prepared = ActionProfile::prepare($name, $input);
    if ($prepared['route_code'] !== $route || $prepared['action'] !== $action
        || ActionProfile::missingProfileFields($name, $input) !== []) {
        throw new LogicException('Некорректное соответствие профиля и операции');
    }
    unset($input['actor']);
    if (!in_array('actor', ActionProfile::missingProfileFields($name, $input), true)) {
        throw new LogicException('Пропуск данных о посетителе не выявлен');
    }

    foreach ([
        $input,
        ['action' => 'unknown'] + $input,
        ['route_code' => 'security_notice'] + $input,
    ] as $invalid) {
        try {
            ActionProfile::prepare($name, $invalid);

            throw new LogicException('Опасная замена профиля');
        } catch (InvalidArgumentException) {
            /*
             * Invalid integration metadata must fail before quota is consumed. The mock transport
             * must not observe the rejected command.
             */
        }
    }
}
$forecast = Shield::local()->reports;
$usage = $forecast->forecast(1000, 700, 300, 100, 500, 30, 10);
if ($usage['status'] !== 'forecast' || $usage['remaining'] !== 400 || !$usage['anomaly']
    || $usage['seconds_left'] !== 133 || $forecast->forecast(500, 900, 500, 1, 30)['status'] !== 'exhausted') {
    throw new LogicException('Нарушена утверждённая граница квоты');
}

$form = ['action' => 'exchange.create', 'network' => ['ip_ref' => str_repeat('a', 64)]];
if (!CommandSchema::accepts(Operation::Assess, $form)
    || CommandSchema::accepts(Operation::Assess, $form + ['email' => []])
    || CommandSchema::accepts(Operation::Assess, $form + ['policy_version' => 2147483648])
    || CommandSchema::accepts(Operation::Assess, $form + ['policy_version' => 0])) {
    throw new LogicException('Пустой профиль почты и неверная версия должны отклоняться до обращения к API');
}

require __DIR__.'/registration.php';
require __DIR__.'/registration-adapter.php';

require __DIR__.'/site.php';

require __DIR__.'/diagnostics.php';
require __DIR__.'/risk-bands.php';
require __DIR__.'/reports.php';

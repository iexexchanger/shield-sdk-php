<?php

declare(strict_types=1);

use IEXExchanger\Shield\Core\Protocol\CommandSchema;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Modules\Integration\Envelope;
use IEXExchanger\Shield\Modules\Network\NetworkFeatures;
use IEXExchanger\Shield\Modules\Registration\RegistrationSession;

require_once __DIR__.'/../vendor/autoload.php';

/*
 * Process identical registration scenarios in PHP and TypeScript. Check attribution
 * even when optional fields are omitted.
 */
$registration = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/registration-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);
$signup = $registration['signup'];
if (!CommandSchema::accepts(Operation::Assess, $signup)
    || !CommandSchema::accepts(Operation::Assess, ['transition_ref' => 'ticket'] + $signup)
    || !CommandSchema::accepts(Operation::Assess, ['transition_ref' => 'ticket', 'step' => 'initial'] + $signup)
    || !CommandSchema::accepts(Operation::Assess, $registration['privilege'] + $signup)) {
    throw new LogicException('Отклонена корректная регистрация');
}

foreach (['flow_id', 'channel', 'occurred_at'] as $field) {
    if (CommandSchema::accepts(Operation::Assess, array_diff_key($signup, [$field => true]))) {
        throw new LogicException('Пропущена привязка регистрации '.$field);
    }
}

foreach ($registration['invalid'] as $invalid) {
    if (CommandSchema::accepts(Operation::Assess, $invalid + $signup)) {
        throw new LogicException('Нарушен контракт регистрации');
    }
}

$event = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/integration-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
)['event'];
$created = Envelope::event($event, 'registration', 'app', 8);

foreach ($registration['invalid_created'] as $invalid) {
    if (CommandSchema::accepts(Operation::Event, $invalid + $created)) {
        throw new LogicException('Исход создания аккаунта содержит сведения другого события');
    }
}
if (!CommandSchema::accepts(Operation::Event, $created + ['account_ref' => str_repeat('a', 64)])
    || CommandSchema::accepts(Operation::Event, $created + ['account_ref' => 'email'])) {
    throw new LogicException('Привязка к аккаунту должна использовать псевдоним');
}

foreach ($registration['events'] as $type => $source) {
    $result = ['type' => $type, 'event_source' => $source, 'evidence_ref' => str_repeat('a', 64)] + $created;
    if (!CommandSchema::accepts(Operation::Event, $result)
        || CommandSchema::accepts(Operation::Event, ['event_source' => 'delivery'] + $result)
        || CommandSchema::accepts(Operation::Event, $result + ['account_ref' => str_repeat('a', 64)])) {
        throw new LogicException('Перепутаны источники исхода регистрации');
    }

    foreach (['assessment_id', 'evidence_ref', 'stream_ref', 'event_source', 'sdk_version'] as $required) {
        if (CommandSchema::accepts(Operation::Event, array_diff_key($result, [$required => true]))) {
            throw new LogicException('Пропущено обязательное поле '.$required);
        }
    }
}

try {
    NetworkFeatures::extract('10.1.0.1', '10.3.0.7', ['10.1.0.1', '10.2.0.1/24'], str_repeat('x', 32), 'site');

    throw new LogicException('Не проверена вторая подсеть прокси');
} catch (InvalidArgumentException) {
    /*
     * An invalid registration must fail before dispatch. Bad context cannot become a
     * verified event.
     */
}

$siteKey = str_repeat('x', 32);
$form = new RegistrationSession($siteKey, 'site', 'checkout', 'web');
$cookie = $form->issue();
$steps = [['open', 0], ['submit', 7200]];
$email = $signup['email'];
$first = $form->signup($cookie, $email, 'web', null, $steps);
if ($first['attempt_id'] !== $form->signup($cookie, $email, 'web')['attempt_id']
    || $first['actor']['session_ref'] === $form->signup($form->issue(), $email, 'web')['actor']['session_ref']
    || $first['registration']['sequence_ref'] !== $registration['sequence']
    || str_contains(json_encode($first, JSON_THROW_ON_ERROR), $cookie)) {
    throw new LogicException('Недопустимая смена сессии или утечка значения cookie');
}
$next = $form->privilege($first, 'bonus', 'grant1');
if ($next['registration']['origin_attempt_id'] !== $first['attempt_id']
    || $next['attempt_id'] !== $form->privilege($first, 'bonus', 'grant1')['attempt_id']) {
    throw new LogicException('Повтор изменил попытку выдачи привилегии');
}

foreach ([
    ['site', 'other', $cookie],
    ['other', 'checkout', $cookie],
    ['site', 'checkout', $cookie.'0'],
] as [$project, $name, $value]) {
    try {
        (new RegistrationSession($siteKey, $project, $name, 'web'))->identity($value);

        throw new LogicException('Принята чужая сессия');
    } catch (InvalidArgumentException) {
        /*
         * Bind a session to its installation and local context. A matching reference from
         * another scope must not authorize the continuation.
         */
    }
}

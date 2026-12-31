<?php

declare(strict_types=1);

use IEXExchanger\Shield\Modules\Network\NetworkFeatures;
use IEXExchanger\Shield\Modules\Registration\RegistrationAdapter;
use IEXExchanger\Shield\Modules\Registration\RegistrationSession;

require_once __DIR__.'/../vendor/autoload.php';

/**
 * The common vector describes server-derived registration context. Compare the
 * resulting references across SDKs.
 */
(function (): void {
    $fixture = json_decode(
        file_get_contents(__DIR__.'/fixtures/sdk/registration-adapter.json'),
        true,
        flags: JSON_THROW_ON_ERROR,
    );
    $sessions = new RegistrationSession(str_repeat('x', 32), 'shop', 'signup', 'web');
    $directory = static function (string $ip): array {
        if ($ip !== '8.8.8.8') {
            throw new LogicException('Неверный источник за прокси');
        }

        return ['category' => 'hosting', 'version' => 'v1', 'observed_at' => time() - 30];
    };
    $key = str_repeat('z', 32);
    $adapter = new RegistrationAdapter($sessions, $key, 'shop', ['10.0.0.0/8'], $directory);
    $address = 'User.99+test@gmail.com';
    $proof = $fixture['proof'];
    $session = [
        'form_duration_ms' => 1520,
        'steps' => [['open', 0], ['submit', 1520]],
        'session_age_seconds' => 0,
        'previous_attempts' => 0,
        'verified' => true,
        'actor' => ['automated' => true], 'cookie' => 'not-sent',
    ];
    $snapshot = $adapter->capture($proof, $address, 'web', '10.0.0.1', '1.2.3.4, 8.8.8.8, 10.0.0.5', $session);
    $input = $snapshot['request'];
    if ($input['attempt_id'] !== $fixture['attempt'] || $input['network']['ip_ref'] !== $fixture['ip']
        || $input['network']['prefix_ref'] !== $fixture['prefix'] || $input['email']['address_ref'] !== $fixture['mail']
        || $input['registration']['sequence_ref'] !== $fixture['sequence']
        || $input['network']['category'] !== 'hosting' || $input['behavior']['previous_attempts'] !== 0
        || isset($input['email']['verified']) || isset($input['actor']['automated'])
        || preg_match('/8\.8\.8\.8|@|cookie|diagnostics|not-sent/', json_encode($input))) {
        throw new LogicException('Нарушен единый контракт приватной формы');
    }

    foreach ([...$fixture['non_public'], null] as $origin) {
        $snapshot = $adapter->capture($proof, $address, 'web', $origin);
        if (isset($snapshot['request']['network']) || $snapshot['diagnostics']['origin'] !== 'unavailable') {
            throw new LogicException('Подставлен общий адрес балансировщика');
        }
    }
    $empty = new RegistrationAdapter($sessions, $key, 'shop', [], static fn (): null => null);
    $missing = $empty->capture($proof, $address, 'web', '8.8.8.8');
    if ($missing['diagnostics']['category'] !== 'no_match' || isset($missing['request']['network']['category'])) {
        throw new LogicException('Успешная проверка без совпадений смешана с отказом источника');
    }
    $raw = new RegistrationAdapter($sessions, $key, 'shop', allowRawIp: true);

    foreach ($fixture['public'] as $origin) {
        $observed = $raw->capture($proof, $address, 'web', $origin);
        if (($observed['request']['network']['ip'] ?? '') !== str_replace('::ffff:', '', $origin)) {
            throw new LogicException('Внешний адрес потерян или не приведён к обычному виду');
        }
    }
    $ipv6 = '2606:4700:4700::1111';
    if ($raw->capture($proof, $address, 'web', $ipv6, 'fake')['request']['network'] !== ['ip' => $ipv6]) {
        throw new LogicException('В режиме открытого IP нельзя прикладывать псевдоним');
    }
    $stale = new RegistrationAdapter($sessions, $key, 'shop', directory: static fn (): array => [
        'category' => 'proxy',
        'version' => 'v1',
        'observed_at' => time() - 301,
    ]);
    $result = $stale->capture($proof, $address, 'web', '8.8.8.8');
    if ($result['diagnostics']['category'] !== 'stale' || isset($result['request']['network']['category'])) {
        throw new LogicException('Нельзя передавать просроченную категорию');
    }
    $snapshot = NetworkFeatures::directory([
        ['prefix' => '8.8.0.0/16', 'category' => 'hosting'],
        ['prefix' => '8.8.8.0/24', 'category' => 'corporate'],
        ['prefix' => '2606:4700::/32', 'category' => 'proxy'],
    ], 'local_7', time() + 3600);
    if ($snapshot('8.8.8.8')['category'] !== 'corporate' || $snapshot('1.2.3.4') !== null
        || $snapshot($ipv6)['category'] !== 'proxy') {
        throw new LogicException('Неверное применение локального справочника');
    }
})();

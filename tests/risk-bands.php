<?php

declare(strict_types=1);

use IEXExchanger\Shield\Core\Http\JsonDocument;
use IEXExchanger\Shield\Modules\Checks\EvidenceValidator;
use IEXExchanger\Shield\Modules\Network\NetworkFeatures;
use IEXExchanger\Shield\Shield;

require_once __DIR__.'/../vendor/autoload.php';

$limits = [9, 29, 44, 59, 69, 84, 100];
$base = [
    'scale_version' => 'bands-1',
    'assessment_status' => 'complete',
    'categories' => ['future.category'],
    'primary_category' => 'future.category',
];

foreach ($limits as $index => $upper) {
    $lower = $index === 0 ? 0 : $limits[$index - 1] + 1;

    for ($score = $lower; $score <= $upper; $score++) {
        $withoutDetails = $base + ['risk_score' => $score, 'risk_band' => 'R'.$index];
        $input = $withoutDetails + ['risk' => ['email' => $score, 'network' => 0, 'behavior' => 0, 'history' => 0]];
        if (EvidenceValidator::accepts($withoutDetails) || !EvidenceValidator::accepts($input)
            || EvidenceValidator::accepts(['risk_band' => 'R'.(($index + 1) % 7)] + $input)) {
            throw new LogicException('Неверный диапазон для балла '.$score);
        }
    }
}
if (EvidenceValidator::accepts(['risk_score' => 0])
    || !EvidenceValidator::accepts([
        'assessment_status' => 'not_assessed',
        'risk_score' => null,
        'risk_band' => null,
        'risk' => null,
    ] + $base)
    || JsonDocument::decode('{"categories":{}}') !== null) {
    throw new LogicException('Неполный ответ нельзя считать допустимым отсутствием оценки');
}

foreach ([['risk_band' => null], ['categories' => []], ['assessment_status' => 'not_assessed'],
    ['scale_version' => 'unknown'], ['categories' => ['future.category', 'future.category']]] as $change) {
    if (EvidenceValidator::accepts($change + $input)) {
        throw new LogicException('Принята неполная или противоречивая оценка');
    }
}

$key = str_repeat('a', 32);
$subject = Shield::local()->registration->googleReference($key, 'project', 'accounts.google.com', '12345');
if ($subject !== hash_hmac('sha256', "shield-identity-v1\0project\0https://accounts.google.com\00012345", $key)
    || $subject !== Shield::local()->registration->googleReference($key, 'project', 'https://accounts.google.com', '12345')
    || $subject === Shield::local()->registration->googleReference($key, 'another', 'https://accounts.google.com', '12345')) {
    throw new LogicException('Потеряна изоляция подтверждённого аккаунта');
}

try {
    Shield::local()->registration->googleReference($key, 'project', 'accounts.google.com.example', '12345');

    throw new LogicException('Принят чужой издатель');
} catch (InvalidArgumentException) {
}

$peer = '10.0.0.2';
$origin = '192.0.2.1';
$proxies = ['10.0.0.0/8'];
$known = NetworkFeatures::observe(
    $peer,
    $origin.', 10.0.0.3',
    $proxies,
    $key,
    'project',
    verifiedOrigin: '::ffff:192.0.2.1',
);
if ($known !== ['status' => 'known', 'network' => NetworkFeatures::extract($origin, null, [], $key, 'project')]
    || NetworkFeatures::observe(
        null,
        $origin,
        $proxies,
        $key,
        'project',
    ) !== ['status' => 'missing', 'reason' => 'no_peer']
    || NetworkFeatures::observe(
        $peer,
        $origin,
        $proxies,
        $key,
        'project',
        verifiedOrigin: '192.0.2.2',
    ) !== ['status' => 'conflict', 'reason' => 'origin_disagreement']) {
    throw new LogicException('Конфликт двух доверенных источников нельзя принимать за известный адрес');
}

/*
 * Twenty identical observations warrant a gateway review. An incomplete
 * proxy chain or a conflicting independent origin is a separate diagnostic.
 */
$missingChain = NetworkFeatures::observe($peer, null, $proxies, $key, 'project');
$conflict = NetworkFeatures::observe($peer, $origin, $proxies, $key, 'project', verifiedOrigin: '192.0.2.2');
$sample = array_fill(0, 20, $known);
$sample[] = $missingChain;
$sample[] = $conflict;
$review = NetworkFeatures::diagnose($sample);
if ($missingChain !== ['status' => 'missing', 'reason' => 'invalid_forwarded_chain']
    || $review !== ['known' => 20, 'missing' => 1, 'conflict' => 1, 'largest_group' => 20, 'check_gateway' => true]
    || NetworkFeatures::diagnose([$known])['check_gateway']) {
    throw new LogicException('Неверная диагностика цепочки прокси');
}

/*
 * Missing evidence still consumes space in the diagnostic sample. Verify
 * that exactly 10,000 entries fit and one more entry exceeds the limit.
 */
$unavailable = array_fill(0, 10000, $missingChain);
if (NetworkFeatures::diagnose($unavailable)['missing'] !== 10000) {
    throw new LogicException('Неверная граница окна');
}
$unavailable[] = $conflict;

try {
    NetworkFeatures::diagnose($unavailable);

    throw new LogicException('Пропущено слишком большое окно без IP');
} catch (InvalidArgumentException $error) {
    if ($error->getMessage() !== 'network_window_too_large') {
        throw $error;
    }
}

/*
 * An infrastructure match may disclose a rule identifier. It must not allow arbitrary
 * provider metadata to reach application logs.
 */
$network = [
    'revision' => 'v1',
    'status' => 'matched',
    'network' => 'example',
    'rules' => ['deny'],
];

foreach ([
    [$network, true],
    [['status' => 'unknown', 'revision' => 'v2'], true],
    [['network' => 'Wrong ID'] + $network, false],
    [['rules' => ['deny', 'deny']] + $network, false],
    [['rules' => [13]] + $network, false],
    [['status' => 'conflict'] + $network, false],
    [['technical' => 1] + $network, false],
    [['address' => 'private'] + $network, false],
    [null, false],
] as [$item, $expected]) {
    if (EvidenceValidator::accepts(['infrastructure' => $item] + $input) !== $expected) {
        throw new LogicException('Ошибка проверки данных провайдера');
    }
}

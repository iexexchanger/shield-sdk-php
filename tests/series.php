<?php

declare(strict_types=1);

use IEXExchanger\Shield\Core\Protocol\CommandSchema;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Modules\Mail\MailFeatures;

require __DIR__.'/../vendor/autoload.php';

/*
 * Use a per-project pseudonym to link repeated attempts. The test must never transfer
 * individual mailbox names between projects.
 */
$data = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/series-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);

foreach ($data['cases'] as $index => [$address, $series]) {
    $email = MailFeatures::extract($address, $data['salt']);
    $expected = $series ?: null;
    if (($email['name_pattern'] ?? null) !== $expected || !CommandSchema::accepts(Operation::Assess, ['email' => $email])) {
        throw new LogicException('Неверная серия в примере '.$index);
    }
    if (str_contains(json_encode($email, JSON_THROW_ON_ERROR), '@')) {
        throw new LogicException('Обнаружен исходный адрес');
    }
}

require __DIR__.'/family.php';

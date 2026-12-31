<?php

declare(strict_types=1);

use IEXExchanger\Shield\Core\Protocol\CommandSchema;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Modules\Mail\Delivery;

require __DIR__.'/../vendor/autoload.php';

/*
 * Share the delivery scenarios with the TypeScript SDK. Compare event references and
 * status mapping for each provider outcome.
 */
$cases = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/delivery-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);

foreach ($cases['codes'] as $code => $reason) {
    $event = ['type' => 'email.bounced', ...Delivery::bounce($code)];
    if ($event['delivery_category'] !== $reason || !CommandSchema::accepts(Operation::Event, $event)) {
        throw new LogicException('Ошибка категории '.$code);
    }
}

foreach ($cases['invalid'] as $code) {
    if (CommandSchema::accepts(Operation::Event, ['type' => 'email.bounced', 'delivery_status' => $code])) {
        throw new LogicException('Ожидается отказ для нештатного кода');
    }
}

foreach ($cases['rejected_events'] as $event) {
    if (CommandSchema::accepts(Operation::Event, $event)) {
        throw new LogicException('Unsupported delivery fields passed validation.');
    }
}

$refs = Delivery::deliveryReferences(str_repeat('a', 32), 'site', 'mta', 'version1');
if (!CommandSchema::accepts(Operation::Event, ['type' => 'email.sent', ...$refs])
    || $refs === Delivery::deliveryReferences(str_repeat('a', 32), 'other', 'mta', 'version1')) {
    throw new LogicException('Требуются независимые метки отправителя');
}
echo "Delivery contract OK\n";

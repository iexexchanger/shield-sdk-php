<?php

declare(strict_types=1);

use IEXExchanger\Shield\Shield;

require dirname(__DIR__).'/vendor/autoload.php';

$usage = Shield::fromEnvironment()->reports->usage([
    'from' => gmdate('Y-m-d\T00:00:00\Z', time() - 86400),
    'to' => gmdate('Y-m-d\T00:00:00\Z'),
]);
echo json_encode($usage, JSON_THROW_ON_ERROR), PHP_EOL;

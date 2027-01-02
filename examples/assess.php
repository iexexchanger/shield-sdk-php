<?php

declare(strict_types=1);

use IEXExchanger\Shield\Shield;

require dirname(__DIR__).'/vendor/autoload.php';

$report = Shield::fromEnvironment()->checks->assess([
    'label' => 'sample',
    'marks' => ['api'],
    'behavior' => ['automated' => true],
    'risk_settings' => ['thresholds' => [5, 15, 30, 55, 75, 95], 'weights' => ['automation' => 47]],
]);
echo json_encode($report, JSON_THROW_ON_ERROR), PHP_EOL;

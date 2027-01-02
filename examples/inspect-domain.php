<?php

declare(strict_types=1);

use IEXExchanger\Shield\Shield;

require dirname(__DIR__).'/vendor/autoload.php';

$features = Shield::local()->mail->features('demo@example.org', str_repeat('a', 48));
echo $features['domain'], PHP_EOL;

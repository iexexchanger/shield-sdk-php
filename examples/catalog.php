<?php

declare(strict_types=1);

use IEXExchanger\Shield\Shield;

require __DIR__.'/bootstrap.php';

/*
 * Discover the available report methods with a reporting credential.
 * This reads the catalog without fetching individual customer activity.
 */
runShieldExample(static function (Shield $shield): void {
    $catalog = $shield->reports->catalog();

    echo implode(PHP_EOL, $catalog->methods), PHP_EOL;
});

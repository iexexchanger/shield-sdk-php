<?php

declare(strict_types=1);

use IEXExchanger\Shield\Shield;

require __DIR__.'/bootstrap.php';

/*
 * A domain inspection sends only the recipient domain. It cannot authorize
 * a registration, even if Shield finds no suspicious signals.
 */
runShieldExample(static function (Shield $client): void {
    $inspection = $client->checks->email(
        ['domain' => (string) getenv('SHIELD_MAIL_DOMAIN', true)],
        (string) getenv('SHIELD_STEP_ID', true),
    );

    echo $inspection->message, PHP_EOL;
});

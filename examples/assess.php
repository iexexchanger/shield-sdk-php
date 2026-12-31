<?php

declare(strict_types=1);

use IEXExchanger\Shield\Shield;

require __DIR__.'/bootstrap.php';

/*
 * Use a previously saved, server-prepared assessment. Do not pass an HTTP
 * form directly to Shield. For an actual transaction, check permits again
 * immediately before committing the same action under its local policy.
 */
runShieldExample(static function (Shield $client): void {
    $input = stream_get_contents(STDIN, 65537);
    if ($input === false || strlen($input) > 65536) {
        throw new InvalidArgumentException();
    }

    $attempt = json_decode($input, true, 64, JSON_THROW_ON_ERROR);
    $assessment = $client->checks->assess($attempt, (string) getenv('SHIELD_STEP_ID', true));

    echo $assessment->verdict->mode->value, ' ', $assessment->verdict->decision->value, PHP_EOL;
    if (!$assessment->verdict->permits(new DateTimeImmutable())) {
        exit(2);
    }
});

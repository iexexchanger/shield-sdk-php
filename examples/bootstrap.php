<?php

declare(strict_types=1);

use IEXExchanger\Shield\Shield;
use IEXExchanger\Shield\ShieldException;

/*
 * Run these examples only as console programs. Composer puts the autoloader
 * in the package root for a source checkout and above the package in an app.
 */
if (PHP_SAPI !== 'cli') {
    exit(1);
}

$autoload = __DIR__.'/../vendor/autoload.php';
require is_file($autoload) ? $autoload : __DIR__.'/../../../autoload.php';

/**
 * Show the recovery action without printing the credential, submitted data,
 * response body or private route. A technical error always yields exit code 1.
 *
 * @param callable(Shield): void $example One server-side operation.
 */
function runShieldExample(callable $example): void
{
    try {
        $example(Shield::fromEnvironment());
    } catch (ShieldException $error) {
        fwrite(STDERR, $error->recoveryAction().PHP_EOL);
        exit(1);
    } catch (Throwable) {
        fwrite(STDERR, "Check the example input and server configuration.\n");
        exit(1);
    }
}

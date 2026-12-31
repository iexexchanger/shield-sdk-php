<?php

declare(strict_types=1);

/*
 * Run the fixture suites in separate processes to isolate their handlers and globals.
 * The platform suite supplies the PostgreSQL and HTTPS services separately.
 */
foreach (['delivery', 'integration', 'series', 'protection', 'controls', 'retry', 'webhook'] as $suite) {
    $process = proc_open([PHP_BINARY, __DIR__.'/'.$suite.'.php'], [], $pipes);
    if (!is_resource($process) || proc_close($process) !== 0) {
        throw new RuntimeException('Failed SDK suite: '.$suite);
    }
    echo $suite, " OK\n";
}

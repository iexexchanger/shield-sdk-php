# Development installation

Use PHP 8.5 with Composer and run `composer install` in the SDK directory. Run `composer test` to verify it locally.

## Offline check

This example uses a synthetic secret. It makes no network request.

```php
<?php

declare(strict_types=1);

use IEXExchanger\Shield\Shield;

require __DIR__.'/vendor/autoload.php';

$features = Shield::local()->mail->features('demo@example.org', str_repeat('a', 48));
echo $features['domain'], PHP_EOL;
```

For a connected client set SHIELD_URL and SHIELD_API_KEY on your server. Set SHIELD_ENVIRONMENT to test or live, and optionally SHIELD_DOMAIN and SHIELD_LANGUAGE. Keep keys and private routes out of logs and browser bundles.

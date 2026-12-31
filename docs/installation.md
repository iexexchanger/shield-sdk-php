# Install iEX Shield

Use 64-bit PHP 8.5 or later in the PHP 8 series with the ctype, curl, filter and intl extensions. Run this command in your application directory to install the SDK from [Packagist](https://packagist.org/packages/iexexchanger/shield-sdk-php).

```sh
composer require iexexchanger/shield-sdk-php
```

Check the installed version with `composer show iexexchanger/shield-sdk-php`. You can run the following example without a Shield account or a network connection.

```php
<?php

use IEXExchanger\Shield\Shield;

require __DIR__.'/vendor/autoload.php';

$attempt = Shield::local()->checks->prepareScreen(email: 'alex@example.com');
echo $attempt['attempt_id'], PHP_EOL;
```

This prepares a signup request locally. To get a decision, [connect your site](../README.md#connect) and [check a signup](../README.md#check-a-signup).

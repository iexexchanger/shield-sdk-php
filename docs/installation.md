# Install Shield

You need read access to [shield-sdk-php](https://github.com/iexexchanger/shield-sdk-php). Add this entry to the `repositories` array in your application's `composer.json`.

```json
{
    "type": "vcs",
    "url": "https://github.com/iexexchanger/shield-sdk-php.git"
}
```

Install the tagged release from your application's directory with Composer authenticated to GitHub.

```sh
composer require iexexchanger/shield-sdk-php:1.0.0
```

The [release](https://github.com/iexexchanger/shield-sdk-php/releases/tag/v1.0.0) also includes a ZIP and SHA-256 checksums for offline distribution. The ZIP contains the SDK source. Composer installs its dependencies.

[Connect your site](../README.md#connect)

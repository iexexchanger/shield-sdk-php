<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Configuration;

use IEXExchanger\Shield\ShieldException;
use SensitiveParameter;

/**
 * Load deployment settings at worker startup. A tenant map replaces the
 * process environment, so missing values cannot fall back to another site.
 *
 * @internal
 */
final class Environment
{
    /**
     * Read only the settings understood by this SDK. Reject numeric strings
     * that a permissive PHP cast would silently truncate or reinterpret.
     *
     * @param array<string, string>|null $settings Server-owned configuration.
     *
     * @throws ShieldException If a required value is missing or invalid.
     */
    public static function load(#[SensitiveParameter] ?array $settings): Settings
    {
        $version = self::read($settings, 'SHIELD_POLICY_VERSION');

        if ($version === null || preg_match('/^[1-9][0-9]{0,9}$/D', $version) !== 1) {
            throw new ShieldException('invalid_configuration');
        }

        return new Settings(
            apiKey: self::read($settings, 'SHIELD_API_KEY') ?? '',
            baseUrl: self::read($settings, 'SHIELD_URL') ?? '',
            environment: self::read($settings, 'SHIELD_ENVIRONMENT') ?? 'live',
            domain: self::read($settings, 'SHIELD_DOMAIN'),
            policyVersion: (int) $version,
            mode: self::read($settings, 'SHIELD_MODE') ?? '',
            ca: self::read($settings, 'SHIELD_CA'),
            language: self::read($settings, 'SHIELD_LANGUAGE'),
        );
    }

    /**
     * Local-only getenv excludes values injected by a FastCGI request.
     * An explicitly supplied null is a configuration error, while an
     * omitted optional setting can use its documented default.
     *
     * @param array<string, mixed>|null $settings
     */
    private static function read(#[SensitiveParameter] ?array $settings, string $name): ?string
    {
        if ($settings === null) {
            $value = getenv($name, true);

            return $value === false ? null : $value;
        }

        if (!array_key_exists($name, $settings)) {
            return null;
        }

        if (!is_string($settings[$name])) {
            throw new ShieldException('invalid_configuration');
        }

        return $settings[$name];
    }
}

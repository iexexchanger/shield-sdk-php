<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Mail;

use IEXExchanger\Shield\Modules\Mail\Generated\MailProviders;
use InvalidArgumentException;

/**
 * Compute privacy-preserving registration and series features locally. Keep the original
 * mailbox name, series mask and project secret out of the result. Exact delivery and
 * family references serve different purposes.
 *
 * @internal
 *
 * @phpstan-type MailboxFeatures array{
 *     domain: string,
 *     address_ref: string,
 *     generated_name_signal: 'low'|'unknown'|'high',
 *     family_version: string,
 *     family_v2_ref: string,
 *     name_pattern?: string
 * }
 */
final class MailFeatures
{
    /**
     * Hash the original local part with the normalized domain for exact
     * matching and derive the alias family independently. Score only the
     * untagged ASCII stem. Relay addresses receive a low signal, and only
     * untagged, non-relay ASCII names can contribute a series reference.
     *
     * @return MailboxFeatures
     *
     * @throws InvalidArgumentException If the secret or address cannot be used.
     */
    public static function extract(
        #[\SensitiveParameter]
        string $address,
        #[\SensitiveParameter]
        string $salt,
        bool $smtpUtf8 = true,
    ): array {
        if (strlen($salt) < 32) {
            throw new InvalidArgumentException('invalid_mail_input');
        }

        $parts = MailAddress::parse($address, $smtpUtf8);
        $local = $parts->local;
        $domain = $parts->domain;
        $base = $parts->base;
        $relay = MailAddress::relay($domain);
        $lowerBase = strtolower($base);
        /*
         * Only the untagged name is scored. An international tag still requires
         * SMTPUTF8, but it does not change the evidence for an ASCII name.
         */
        $signal = match (true) {
            $relay => 'low',
            preg_match('/[^\x00-\x7f]/', $base) === 1 => 'unknown',
            NameSignal::generated($base) => 'high',
            default => 'low',
        };

        $features = [
            'domain' => $domain,
            'address_ref' => hash_hmac('sha256', $local.'@'.$domain, $salt),
            'generated_name_signal' => $signal,
            'family_version' => MailProviders::VERSION,
            'family_v2_ref' => $parts->familyReference($salt),
        ];

        /*
         * Restrict pattern extraction to intact ASCII names. Tags or individual bytes of
         * international names could otherwise form false series. Hash the mask locally before
         * returning any reference.
         */
        if (!$parts->international && $local === $base && !$relay) {
            $mask = MailPattern::mask($lowerBase);

            if ($mask !== null) {
                $digest = hash_hmac('sha256', "mail-series-v2\0".$domain."\0".$mask, $salt);
                $features['name_pattern'] = 'mp2_'.substr($digest, 0, 32);
            }
        }

        return $features;
    }

    /**
     * Ignore invalid mailboxes and known relays, then group untagged names by normalized
     * domain and prefix. Remove leading zeroes and collapse duplicate numbers before
     * checking for a run of four. The order in which the worker received the addresses does
     * not affect the result.
     *
     * @param array<array-key, string> $addresses
     */
    public static function sequentialSuffixes(#[\SensitiveParameter] array $addresses): bool
    {
        $groups = [];

        foreach ($addresses as $address) {
            if (! is_string($address)) {
                continue;
            }

            try {
                $mailbox = MailAddress::parse($address, true);
                $domain = $mailbox->domain;
                $base = $mailbox->base;
            } catch (InvalidArgumentException) {
                continue;
            }

            if (MailAddress::relay($domain)) {
                continue;
            }

            $prefix = rtrim($base, '0123456789');
            $digits = substr($base, strlen($prefix));

            if (strlen($prefix) < 3 || $digits === '' || strlen($digits) > 12) {
                continue;
            }

            $number = ltrim($digits, '0');
            $groups[$domain."\0".$prefix][$number === '' ? '0' : $number] = true;
        }

        foreach ($groups as $values) {
            foreach ($values as $number => $_) {
                /*
                 * Twelve digits fit exactly even without a 64-bit integer. Canonical numeric spelling
                 * ensures that 001 and 1 contribute a single value to the sequence.
                 */
                $start = (float) $number;

                if (isset(
                    $values[sprintf('%.0f', $start + 1)],
                    $values[sprintf('%.0f', $start + 2)],
                    $values[sprintf('%.0f', $start + 3)],
                )) {
                    return true;
                }
            }
        }

        return false;
    }
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Mail;

use IEXExchanger\Shield\Modules\Mail\Generated\MailCharacters;
use IEXExchanger\Shield\Modules\Mail\Generated\MailProviders;
use InvalidArgumentException;

/**
 * Parse mailbox components consistently for local feature extraction and provider rules.
 * Keep the original parts in process memory and exclude them from reports and diagnostic
 * logs.
 *
 * @internal
 */
final readonly class MailAddress
{
    /**
     * Keep the validated recipient and its normalized routing domain together.
     * Construction is private so features cannot combine the family of one
     * address with the delivery reference of another.
     */
    private function __construct(
        /**
         * Exact local part before the address separator, including
         * case and any plus tag. The delivery reference uses this
         * spelling so provider aliases remain distinct recipients.
         */
        #[\SensitiveParameter]
        public string $local,

        /**
         * ASCII routing domain after IDNA processing. This is the lookup key for provider
         * rules and the domain used when deriving an exact address reference.
         */
        public string $domain,

        /**
         * Portion of the local part before the first plus sign. Name analysis uses this stem
         * so a tag added for routing does not influence the generated-name signal.
         */
        #[\SensitiveParameter]
        public string $base,

        /**
         * Whether any byte in the original local part requires SMTPUTF8. An international tag
         * also sets this flag, even when the untagged stem contains only ASCII letters.
         */
        public bool $international,
    ) {
    }

    /**
     * Expose only whether delivery requires SMTPUTF8 when an object is inspected. The local
     * part, tags and routing domain can identify a mailbox even if the original address
     * string has already been discarded.
     *
     * @return array<string,bool>
     */
    public function __debugInfo(): array
    {
        return ['smtpUtf8' => $this->international];
    }

    /**
     * Persistence is supported only for derived references. Reject attempts
     * to serialize the temporary input, including through a queued closure.
     */
    public function __serialize(): never
    {
        throw new \LogicException('mail_input_not_serializable');
    }

    /**
     * Reject characters that can disappear during IDNA processing or display.
     * Inspect the entire input before normalization to avoid silently modifying
     * the recipient. U+FFFD can also indicate earlier decoding loss.
     */
    private const string FORBIDDEN_GRAPHICS = '/[\x{034F}\x{115F}\x{1160}\x{17B4}\x{17B5}\x{180B}-\x{180D}'
        .'\x{180F}\x{3164}\x{FE00}-\x{FE0F}\x{FFA0}\x{FFFD}\x{E0100}-\x{E01EF}]/u';

    /**
     * Match the domain profile used by the API and Node.js. Some ICU versions
     * reject these uppercase characters or expand capital sharp S to two
     * ASCII letters. Both outcomes change the match against the same domain
     * supplied as Punycode. Map only the affected characters and leave the
     * remaining case, direction and label checks to the IDNA implementation.
     *
     * @throws InvalidArgumentException If Unicode mapping fails.
     */
    private static function mapDomainCase(#[\SensitiveParameter] string $domain): string
    {
        $mapped = preg_replace_callback(
            '/[\x{04C0}\x{10A0}-\x{10C5}\x{1E9E}\x{2132}\x{2183}]/u',
            static function (array $match): string {
                $letter = \IntlChar::tolower($match[0]);

                if (!is_string($letter)) {
                    throw new InvalidArgumentException('invalid_email');
                }

                return $letter;
            },
            $domain,
        );

        return $mapped ?? throw new InvalidArgumentException('invalid_email');
    }

    /**
     * Return the original local part, ASCII domain, stem before the first plus and SMTPUTF8
     * requirement. Series detection uses the same parser as reference generation without
     * retaining the local part.
     *
     * @throws InvalidArgumentException If the address or its international form is unsupported.
     */
    public static function parse(#[\SensitiveParameter] string $address, bool $smtpUtf8): self
    {
        /*
         * Check input length and separator count before splitting or IDNA processing. This
         * bounds temporary allocations even with many repeated separators.
         */
        if (strlen($address) > 4096 || substr_count($address, '@') !== 1) {
            throw new InvalidArgumentException('invalid_mail_input');
        }

        [$local, $domain] = explode('@', $address);
        if ($local === '' || strlen($local) > 64 || $domain === ''
            || preg_match(MailCharacters::INVALID_NAME, $local) !== 0
            || preg_match('/[^\p{L}\p{M}\p{N}\p{P}\p{S}]/u', $domain) !== 0
            || strpbrk($local, '()<>[]:;@\\,"') !== false
            || preg_match(self::FORBIDDEN_GRAPHICS, $address) !== 0
            || strpbrk($domain, '/%?#@:\\') !== false
            || preg_match('/(^\.|\.\.|\.$)/D', $local)
        ) {
            throw new InvalidArgumentException('invalid_email');
        }

        $ascii = idn_to_ascii(
            self::mapDomainCase($domain),
            IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_USE_STD3_RULES | IDNA_CHECK_BIDI | IDNA_CHECK_CONTEXTJ,
        );
        if (
            ! $ascii
            || ! str_contains($ascii, '.')
            || str_ends_with($ascii, '.')
            || preg_match('/\.[0-9]+$/D', $ascii)
            || strlen($local.'@'.$ascii) > 254
        ) {
            throw new InvalidArgumentException('invalid_email');
        }
        /*
         * Check both Unicode input and received Punycode. IDNA implementations disagree on
         * Mongolian soft hyphen handling, so accepting it could yield different domains across
         * SDKs.
         */
        if (str_contains($ascii, 'xn--')) {
            $decoded = idn_to_utf8($ascii, IDNA_NONTRANSITIONAL_TO_UNICODE);

            if ($decoded === false || str_contains($decoded, "\u{1806}")) {
                throw new InvalidArgumentException('invalid_email');
            }
        }

        $international = preg_match('/[^\x00-\x7f]/', $local) === 1;

        if ($international && ! $smtpUtf8) {
            throw new InvalidArgumentException('smtp_utf8_required');
        }

        $base = explode('+', $local, 2)[0];

        return new self(
            local: $local,
            domain: $ascii,
            base: $base,
            international: $international,
        );
    }

    /**
     * Apply an alias rule only on an exact provider match. Preserve the supplied identity
     * for international local parts, unknown rules and empty tags. Bind the result to the
     * registry version and project secret.
     */
    public function familyReference(
        #[\SensitiveParameter]
        string $salt,
    ): string {
        $identity = $this->local.'@'.$this->domain;
        $rule = MailProviders::RULES[$this->domain] ?? null;

        if (!$this->international && $rule !== null && $this->local !== $this->base.'+') {
            $name = self::providerName($rule['mode'], $this->local, $this->base);

            if ($name !== null) {
                $identity = $name.'@'.$rule['canonical'];
            }
        }

        return hash_hmac('sha256', MailProviders::VERSION."\0".$identity, $salt);
    }

    /**
     * Select the provider's canonical spelling when its rule is understood. Returning null
     * keeps the original address intact when a registry introduces an unfamiliar rule.
     */
    private static function providerName(
        string $mode,
        #[\SensitiveParameter]
        string $local,
        #[\SensitiveParameter]
        string $base,
    ): ?string {
        return match ($mode) {
            'gmail' => preg_match('/^[a-zA-Z0-9]+(?:\.[a-zA-Z0-9]+)*$/D', $base)
                ? strtolower(str_replace('.', '', $base)) : null,
            'plus' => preg_match('/^[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*$/D', $base)
                ? $base : null,
            'yandex' => preg_match('/^[a-zA-Z0-9]+(?:[.-][a-zA-Z0-9]+)*$/D', $local)
                ? strtolower(str_replace('.', '-', $local)) : null,
            default => null,
        };
    }

    /**
     * Compare the complete normalized domain with known forwarding services. Their normal
     * address allocation can produce random names, so their aliases need separate handling.
     */
    public static function relay(string $domain): bool
    {
        return in_array($domain, [
            'private.icloud.com', 'privaterelay.appleid.com',
            'mozmail.com', 'duck.com', 'simplelogin.com',
        ], true);
    }
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Registration;

use Closure;
use IEXExchanger\Shield\Core\Validation\Fields;
use InvalidArgumentException;
use SensitiveParameter;

/**
 * Prepare server-side context for registrations and the first grant of a benefit. The
 * application verifies identity claims, chooses the entry point and decides when to start a
 * separate privilege check.
 */
final readonly class Registration
{
    /**
     * Benefit codes that can be evaluated independently of signup. Select the code of the
     * grant being requested before opening its review workflow.
     */
    public const array BENEFITS = RegistrationContext::BENEFITS;

    /**
     * Supported registration entry points for session issuers. The entry describes how the
     * form was opened and remains separate from the assessment's transport channel.
     */
    public const array ENTRIES = RegistrationContext::ENTRIES;

    /**
     * Required producer for each registration outcome. Use this mapping when selecting which
     * application worker can attest to a completed action.
     */
    public const array SOURCES = RegistrationContext::SOURCES;

    /**
     * Derive a stable reference within one project from the Google issuer and subject
     * already verified by the identity library. The subject is case-sensitive. Use the
     * original subject claim even when the account's email address has changed.
     *
     * @throws InvalidArgumentException If the secret, project, issuer or subject is invalid.
     */
    public function googleReference(
        #[\SensitiveParameter]
        string $secret,
        string $project,
        string $issuer,
        #[\SensitiveParameter]
        string $subject,
    ): string {
        if (strlen($secret) < 32 || !Fields::validId($project)
            || !in_array($issuer, ['accounts.google.com', 'https://accounts.google.com'], true)
            || !preg_match('/^[\x21-\x7e]{1,255}$/D', $subject)) {
            throw new InvalidArgumentException('invalid_identity_context');
        }

        /*
         * Both accepted issuer strings designate the same issuer. Preserve the exact case of the
         * subject because it is an opaque identity identifier.
         */
        return hash_hmac('sha256', "shield-identity-v1\0".$project."\0https://accounts.google.com\0".$subject, $secret);
    }

    /**
     * Create a proof issuer for a single project, form and entry point. Give it a dedicated
     * server key of at least 32 bytes and issue a separate proof for each opened form. Keep
     * the issuer settings available to every worker that accepts those forms.
     *
     * @throws InvalidArgumentException If the key, identifiers or entry point are invalid.
     */
    public function session(
        #[SensitiveParameter]
        string $key,
        string $project,
        string $form,
        string $entry,
    ): RegistrationSession {
        return new RegistrationSession($key, $project, $form, $entry);
    }

    /**
     * Connect a project's form sessions to the server that captures submissions. List only
     * proxies trusted to supply forwarding headers. The adapter derives local references by
     * default. A directory can add network categories. Raw IP submission requires explicit
     * selection and excludes directory enrichment.
     *
     * @param list<string> $trustedProxies
     *
     * @throws InvalidArgumentException If the session scope, secret or network options conflict.
     */
    public function adapter(
        RegistrationSession $sessions,
        #[SensitiveParameter]
        string $secret,
        string $project,
        array $trustedProxies = [],
        ?Closure $directory = null,
        bool $allowRawIp = false,
    ): RegistrationAdapter {
        return new RegistrationAdapter(
            $sessions,
            $secret,
            $project,
            $trustedProxies,
            $directory,
            $allowRawIp,
        );
    }

    /**
     * Set the review queue, waiting period and response to temporary failures for one
     * benefit. Use a stable queue name without personal details. The resulting policy guides
     * the first grant and leaves the signup flow independent.
     *
     * @throws InvalidArgumentException If the benefit, owner, duration or failure policy is invalid.
     */
    public function privilegePolicy(
        string $benefit,
        string $owner = 'operations',
        int $seconds = 3600,
        string $failure = 'retry',
        bool $manual = false,
    ): PrivilegePolicy {
        return new PrivilegePolicy(
            benefit: $benefit,
            owner: $owner,
            seconds: $seconds,
            failure: $failure,
            manual: $manual,
        );
    }
}

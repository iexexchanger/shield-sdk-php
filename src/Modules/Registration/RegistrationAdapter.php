<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Registration;

use Closure;
use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Modules\Integration\Envelope;
use IEXExchanger\Shield\Modules\Mail\MailFeatures;
use IEXExchanger\Shield\Modules\Network\NetworkFeatures;
use InvalidArgumentException;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * Assemble one form's registration request on the server. Take the email from the form,
 * the peer address from the connection and timing from the server session. Retain
 * diagnostics locally.
 */
final readonly class RegistrationAdapter
{
    /**
     * Server-held key used to derive mailbox and network references for this adapter. The
     * session issuer maintains its own key for verifying the form proof.
     */
    private SensitiveParameterValue $secret;

    /**
     * Reject a session issuer belonging to a different project and reject raw IP submission
     * combined with a directory. Keep the local feature secret in a sensitive value so
     * diagnostics cannot accidentally expose it.
     *
     * @param list<string> $trustedProxies
     *
     * @throws InvalidArgumentException If the session scope, secret or network options conflict.
     */
    public function __construct(
        /**
         * Issuer that verifies each submitted form proof and supplies the signup identifiers.
         * Its project must match the scope used for local network references.
         */
        private RegistrationSession $sessions,
        #[SensitiveParameter]
        string $secret,

        /**
         * Identifier shared by this adapter and its session issuer. It scopes the visitor's
         * network references to the project processing the registration.
         */
        private string $project,

        /**
         * IPv4 and IPv6 hosts or CIDR ranges permitted to supply forwarding information. With
         * an empty list the adapter resolves the visitor from the socket peer alone.
         */
        private array $trustedProxies = [],

        /**
         * Optional local lookup for a resolved public IP. A null value disables enrichment. A
         * configured lookup may return null when its current snapshot has no matching range.
         */
        private ?Closure $directory = null,

        /**
         * Explicit choice to include the resolved visitor address in
         * the assessment. The default derives references locally, and
         * enabling raw submission excludes directory enrichment.
         */
        private bool $allowRawIp = false,
    ) {
        if (
            strlen($secret) < 32
            || !$sessions->belongsTo($project)
            || ($allowRawIp && $directory !== null)
        ) {
            throw new InvalidArgumentException('invalid_registration_adapter');
        }
        $this->secret = new SensitiveParameterValue($secret);
    }

    /**
     * Assemble a signup request from a proof, mailbox and optional observations taken from
     * the server session. Preserve measured zeroes and omit missing fields. Persist the
     * request for retries and keep the separate diagnostics in the application.
     *
     * @param array{
     *     steps?: list<array{string, int}>,
     *     form_duration_ms?: int,
     *     session_age_seconds?: int,
     *     previous_attempts?: int
     * } $session
     *
     * @return array{request: array<string, mixed>, diagnostics: array<string, string>}
     */
    public function capture(
        #[SensitiveParameter]
        string $proof,
        #[SensitiveParameter]
        string $address,
        string $channel,
        #[SensitiveParameter]
        ?string $peer,
        #[SensitiveParameter]
        ?string $forwardedFor = null,
        #[SensitiveParameter]
        array $session = [],
    ): array {
        $salt = $this->secret->getValue();
        $email = MailFeatures::extract($address, $salt);
        $input = $this->sessions->signup($proof, $email, $channel, null, $session['steps'] ?? []);
        $diagnostics = [
            'origin' => 'unavailable',
            'category' => $this->directory ? 'unavailable' : 'disabled',
            'sequence' => isset($input['registration']['sequence_ref']) ? 'measured' : 'unavailable',
        ];

        foreach (['form_duration_ms', 'session_age_seconds', 'previous_attempts'] as $field) {
            $diagnostics[$field] = isset($session[$field]) ? 'measured' : 'unavailable';

            if (isset($session[$field])) {
                $input['behavior'][$field] = $session[$field];
            }
        }

        $origin = $this->origin($peer, $forwardedFor, $diagnostics);

        if ($origin !== null) {
            $diagnostics['origin'] = 'measured';
            $input['network'] = $this->allowRawIp
                ? ['ip' => $origin]
                : NetworkFeatures::extract($origin, null, [], $salt, $this->project);
            $input['network'] += $this->lookup($origin, strtotime($input['occurred_at']), $diagnostics);
        }

        return ['request' => Envelope::assessment($input, $input['route_code']), 'diagnostics' => $diagnostics];
    }

    /**
     * Resolve the peer and forwarding chain using the configured proxy list. Distinguish an
     * absent peer, an internal address and malformed forwarding data in diagnostics. A
     * broken proxy configuration remains an error for the operator to fix.
     *
     * @param array<string, string> $diagnostics
     */
    private function origin(
        #[SensitiveParameter]
        ?string $peer,
        #[SensitiveParameter]
        ?string $forwardedFor,
        array &$diagnostics,
    ): ?string {
        if ($peer === null || $peer === '') {
            $diagnostics['reason'] = 'no_peer';

            return null;
        }

        try {
            $address = NetworkFeatures::publicOrigin($peer, $forwardedFor, $this->trustedProxies);

            if ($address === null) {
                $diagnostics['reason'] = 'internal_address';
            }

            return $address;
        } catch (InvalidArgumentException $error) {
            if (!in_array($error->getMessage(), ['invalid_forwarded_chain', 'invalid_network_address'], true)) {
                throw $error;
            }
            $diagnostics['reason'] = $error->getMessage();

            return null;
        }
    }

    /**
     * Classify a public origin only when the directory provides a supported
     * category, version and observation less than five minutes old.
     * Preserve the distinction between a missing match, a stale record and
     * a failed lookup. None of these cases supplies a network category.
     *
     * @param array<string, string> $diagnostics
     *
     * @return array{}|array{category: string, source: 'local', source_version: string, observed_at: string}
     */
    private function lookup(#[SensitiveParameter] string $address, int $now, array &$diagnostics): array
    {
        if ($this->directory === null) {
            return [];
        }

        try {
            $record = ($this->directory)($address);
        } catch (\Exception) {
            $diagnostics['reason'] = 'directory_unavailable';

            return [];
        }

        /*
         * A successful lookup can yield no matching row. Keep that outcome separate from an
         * unavailable directory without assigning an unsupported safe category.
         */
        if ($record === null) {
            $diagnostics['category'] = 'no_match';

            return [];
        }

        if (!is_array($record)) {
            $diagnostics['reason'] = 'directory_unknown';

            return [];
        }

        if (($record['expired'] ?? false) === true) {
            $diagnostics['category'] = 'stale';

            return [];
        }

        $category = $record['category'] ?? null;
        $time = $record['observed_at'] ?? null;
        $version = $record['version'] ?? null;

        if (
            !is_int($time)
            || $time < 1
            || $time > $now
            || !is_string($version)
            || !Fields::validId($version)
            || !in_array($category, NetworkFeatures::CATEGORIES, true)
        ) {
            $diagnostics['reason'] = 'directory_unknown';

            return [];
        }

        if ($now - $time >= 300) {
            $diagnostics['category'] = 'stale';

            return [];
        }

        $diagnostics['category'] = 'measured';

        return [
            'category' => $category,
            'source' => 'local',
            'source_version' => $version,
            'observed_at' => gmdate('Y-m-d\TH:i:s\Z', $time),
        ];
    }
}

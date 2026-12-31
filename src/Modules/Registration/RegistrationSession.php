<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Registration;

use IEXExchanger\Shield\Core\Protocol\CommandSchema;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Modules\Integration\Envelope;
use InvalidArgumentException;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * Issue a server-side proof for each opened registration form. A proof identifies a
 * session without establishing mailbox ownership or permission to act. Enforce single
 * use with a unique attempt in the application database.
 */
final readonly class RegistrationSession
{
    /**
     * Dedicated server key for signing form proofs and deriving scoped identifiers. The
     * sensitive wrapper keeps its bytes out of ordinary object inspection.
     */
    private SensitiveParameterValue $key;

    /**
     * Validate the key length, project and form identifiers and ensure the entry point is
     * supported. These settings become part of every derived reference, so a proof presented
     * under a different form or entry point will fail verification.
     *
     * @throws InvalidArgumentException If the key, identifiers or entry point are invalid.
     */
    public function __construct(
        #[SensitiveParameter]
        string $key,

        /**
         * Project that owns the form. The project identifier participates in every derived
         * reference and must match the project configured on the capture adapter.
         */
        private string $project,

        /**
         * Stable name of the server-side form definition. Separate names keep proofs and
         * timing sequences distinct when a project offers several registration forms.
         */
        private string $form,

        /**
         * Registration entry point selected by the server. It appears in the assessment
         * context and selects the invitation route for sessions opened through an invitation.
         */
        private string $entry,
    ) {
        if (
            strlen($key) < 32
            || !Fields::validId($project)
            || !Fields::validId($form)
            || !in_array($entry, RegistrationContext::ENTRIES, true)
        ) {
            throw new InvalidArgumentException('invalid_registration_settings');
        }
        $this->key = new SensitiveParameterValue($key);
    }

    /**
     * Create a signed proof valid for the requested number of seconds. Store it per tab in
     * the server session and keep it out of URLs, logs and Shield requests.
     *
     * @throws InvalidArgumentException If the lifetime falls outside 60 to 1800 seconds.
     */
    public function issue(int $lifetime = 900): string
    {
        if ($lifetime < 60 || $lifetime > 1800) {
            throw new InvalidArgumentException('invalid_registration_lifetime');
        }

        $body = bin2hex(random_bytes(32)).'.'.(time() + $lifetime);

        return $body.'.'.$this->digest('proof', $body);
    }

    /**
     * Verify the proof and derive separate identifiers for each purpose. Persist the account
     * reference as a user identifier only after account creation succeeds.
     *
     * @return array{expires:int,attempt_id:string,flow_id:string,mail_attempt:string,session_ref:string,user_ref:string}
     *
     * @throws InvalidArgumentException If the proof is malformed, expired or outside this scope.
     */
    public function identity(#[SensitiveParameter] string $proof): array
    {
        if (!preg_match('/^([a-f0-9]{64}\.([0-9]{10}))\.([a-f0-9]{64})$/D', $proof, $matches)
            || !hash_equals($this->digest('proof', $matches[1]), $matches[3])
            || (int) $matches[2] <= time()) {
            throw new InvalidArgumentException('invalid_registration_session');
        }

        return [
            'expires' => (int) $matches[2],
            'attempt_id' => $this->digest('signup', $matches[1]),
            'flow_id' => $this->digest('flow', $matches[1]),
            'mail_attempt' => $this->digest('mail', $matches[1]),
            'session_ref' => $this->digest('session', $matches[1]),
            'user_ref' => $this->digest('account', $matches[1]),
        ];
    }

    /**
     * Prepare the registration route from a valid form proof and locally derived mailbox
     * features. Network references are optional. Supply ordered step names and elapsed
     * milliseconds from form opening when available. Raw mailbox and IP values are excluded
     * from this session-based path.
     *
     * @param array{domain: string, address_ref: string, ...<string, string|bool>} $email
     * @param array<string, string>|null $network
     * @param list<array{string, int}> $steps
     *
     * @return array<string, mixed>
     */
    public function signup(
        #[SensitiveParameter]
        string $proof,
        #[SensitiveParameter]
        array $email,
        string $channel,
        #[SensitiveParameter]
        ?array $network = null,
        array $steps = [],
    ): array {
        $ids = $this->identity($proof);

        if (
            !isset($email['address_ref'], $email['domain'])
            || isset($email['address'])
            || isset($network['ip'])
        ) {
            throw new InvalidArgumentException('registration_requires_references');
        }

        $context = ['entry' => $this->entry, 'stage' => 'signup'];

        if ($steps !== []) {
            $context['sequence_ref'] = $this->sequence($steps);
        }

        $input = [
            'action' => 'auth.register',
            'attempt_id' => $ids['attempt_id'],
            'flow_id' => $ids['flow_id'],
            'occurred_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'channel' => $channel,
            'actor' => ['type' => 'new', 'session_ref' => $ids['session_ref'], 'user_ref' => $ids['user_ref']],
            'email' => $email,
            'registration' => $context,
        ];
        if ($network !== null) {
            $input['network'] = $network;
        }

        return Envelope::assessment($input, $this->entry === 'invitation' ? 'invitation' : 'registration');
    }

    /**
     * Build an independent assessment for the first grant of a benefit. Read the signup
     * reference from a verified account record and collect fresh session evidence. Reuse the
     * saved request on retry.
     *
     * @param array<string, mixed> $signup Stored signup assessment to revalidate.
     * @param array<string, string>|null $network
     *
     * @return array<string, mixed>
     */
    public function privilege(
        #[SensitiveParameter]
        array $signup,
        string $benefit,
        string $command,
        #[SensitiveParameter]
        ?array $network = null,
        ?string $target = null,
    ): array {
        if (
            !Fields::validId($command)
            || isset($network['ip'])
            || !CommandSchema::accepts(Operation::Assess, $signup)
            || ($signup['registration']['stage'] ?? null) !== 'signup'
            || $signup['registration']['entry'] !== $this->entry
            || !isset($signup['actor']['user_ref'], $signup['email']['address_ref'], $signup['flow_id'], $signup['channel'])
        ) {
            throw new InvalidArgumentException('invalid_registration_origin');
        }

        $context = [
            'entry' => $this->entry,
            'stage' => 'privilege',
            'origin_attempt_id' => $signup['attempt_id'],
            'benefit' => $benefit,
        ];
        if ($target !== null) {
            $context['target_ref'] = $target;
        }

        $input = [
            'action' => 'auth.register',
            'attempt_id' => $this->digest('privilege', $signup['attempt_id'].'.'.$command),
            'flow_id' => $signup['flow_id'],
            'occurred_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'channel' => $signup['channel'],
            'actor' => ['type' => 'user', 'user_ref' => $signup['actor']['user_ref']],
            'email' => $signup['email'],
            'registration' => $context,
        ];
        if ($network !== null) {
            $input['network'] = $network;
        }

        return Envelope::assessment($input, $signup['route_code']);
    }

    /**
     * Reduce intervals to four timing ranges and preserve the order of steps. Excluding
     * absolute times and personal fields keeps observations comparable within this form.
     *
     * @param list<array{0:string,1:int}> $steps
     */
    private function sequence(array $steps): string
    {
        if (count($steps) > 16 || !array_is_list($steps)) {
            throw new InvalidArgumentException('invalid_registration_sequence');
        }

        $previous = 0;
        $parts = [];

        foreach ($steps as $step) {
            if (
                !is_array($step)
                || array_keys($step) !== [0, 1]
                || !in_array($step[0], ['open', 'edit', 'submit', 'verify', 'finish'], true)
                || !is_int($step[1])
                || $step[1] < $previous
                || $step[1] > 1800000
            ) {
                throw new InvalidArgumentException('invalid_registration_sequence');
            }

            $gap = $step[1] - $previous;
            $bucket = match (true) {
                $gap < 1000 => 0,
                $gap < 5000 => 1,
                $gap < 30000 => 2,
                default => 3,
            };
            $parts[] = $step[0].':'.$bucket;
            $previous = $step[1];
        }

        return $this->digest('sequence', implode(',', $parts));
    }

    /**
     * Return a stable identifier for the combination of project, form, entry point and
     * signing key. Use it to choose the correct verifier for a saved receipt during key
     * rotation. Keep the old verifier available until its proofs expire.
     */
    public function scope(): string
    {
        return $this->digest('scope', '');
    }

    /**
     * Check the project before attaching these sessions to an adapter. Reusing a session
     * issuer across project boundaries would mix independent identity scopes.
     */
    public function belongsTo(string $project): bool
    {
        return $this->project === $project;
    }

    /**
     * Derive a purpose-specific reference in the registration namespace. The ordered fields
     * and separators must match across all workers processing the same form.
     */
    private function digest(string $kind, #[SensitiveParameter] string $value): string
    {
        $context = ['registration-v1', $this->project, $this->form, $this->entry, $kind, $value];

        return hash_hmac('sha256', implode("\0", $context), $this->key->getValue());
    }
}

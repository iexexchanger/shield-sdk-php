<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Exchange;

use DateTimeImmutable;
use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Modules\Checks\Assessment;
use IEXExchanger\Shield\Modules\Checks\Decision;
use IEXExchanger\Shield\Modules\Checks\Result\EnforcementMode;
use InvalidArgumentException;
use LogicException;
use PDO;
use RuntimeException;

/**
 * Bind one server-side quote to a local reserve operation across tabs and devices.
 * Authenticate the actor before returning saved terms. Keep the reference secret
 * separate from the Shield credential.
 */
final readonly class ReserveIntent
{
    private string $project;

    private string $reference;

    private string $attempt;

    private string $binding;

    private string $actor;

    private string $direction;

    private string $recipient;

    private string $units;

    private int $deadline;

    private string $claimant;

    /**
     * Validate the complete quote and derive a stable operation reference and an attempt
     * bound to its terms. Rebuilding the same terms reproduces both identifiers. Each
     * instance also receives a fresh claimant token so concurrent workers can be
     * distinguished locally.
     *
     * @param array{project:string,operation:string,actor:string,quote:string,direction:string,recipient:string,units:string,valid_until:int} $terms
     *
     * @throws InvalidArgumentException If the terms or reference secret are invalid.
     */
    public function __construct(
        #[\SensitiveParameter]
        array $terms,
        #[\SensitiveParameter]
        string $secret,
    ) {
        $fields = ['project', 'operation', 'actor', 'quote', 'direction', 'recipient'];

        foreach ($fields as $name) {
            if (!Fields::validId($terms[$name] ?? null)) {
                throw new InvalidArgumentException('invalid_intent');
            }
        }

        if (count($terms) !== 8 || strlen($secret) < 32
            || !is_string($terms['units'] ?? null) || !preg_match('/^[1-9][0-9]{0,17}$/D', $terms['units'])
            || !is_int($terms['valid_until'] ?? null) || $terms['valid_until'] < 1 || $terms['valid_until'] > 253402300799) {
            throw new InvalidArgumentException('invalid_intent');
        }

        $mac = static fn (string ...$parts): string => hash_hmac('sha256', implode("\0", $parts), $secret);
        $this->project = $terms['project'];
        $this->direction = $terms['direction'];
        $this->deadline = $terms['valid_until'];
        $this->units = $terms['units'];
        $this->actor = $mac('actor-v1', $this->project, $terms['actor']);
        $this->recipient = $mac('recipient-v1', $this->project, $terms['recipient']);
        $this->reference = 'op_'.$mac('operation-v1', $this->project, $terms['operation']);
        $this->attempt = 'a_'.$mac(
            'terms-v1',
            $this->reference,
            $terms['actor'],
            $terms['quote'],
            $this->direction,
            $terms['recipient'],
            $this->units,
            (string) $this->deadline,
        );
        $this->binding = $mac('binding-v1', $this->attempt);
        $this->claimant = bin2hex(random_bytes(16));
    }

    /**
     * Build the public part of an exchange assessment without exposing amounts or raw
     * recipients. Persist the complete request and its step key separately for exact
     * retries.
     *
     * @return array{attempt_id:string,flow_id:string,action:string,exchange:array<string,string>}
     */
    public function fields(): array
    {
        return [
            'attempt_id' => $this->attempt,
            'flow_id' => $this->reference,
            'action' => 'exchange.create',
            'exchange' => [
                'direction_ref' => $this->direction,
                'recipient_ref' => $this->recipient,
                'operation_ref' => $this->reference,
            ],
        ];
    }

    /**
     * Claim the operation outside a transaction before the network call. Continue only on
     * claimed or retry. Recheck local ownership before showing an existing order.
     *
     * @throws LogicException If called inside a transaction.
     */
    public function claim(PDO $db): string
    {
        if ($db->inTransaction()) {
            throw new LogicException('claim_before_transaction');
        }

        return self::query($db, 'SELECT shield_client.claim(?,?,?,?,?,?,?,?)', [
            $this->project, $this->reference, $this->binding, $this->actor, $this->direction,
            $this->units, $this->deadline, $this->claimant,
        ]);
    }

    /**
     * Match the report to this attempt and enforce both expiry times. A review or
     * verification may expose the quote without authorizing a reserve. Local checks still
     * apply in shadow mode.
     *
     * @return 'hold'|'quote'|'wait'|'deny'
     */
    public function admission(Assessment $report): string
    {
        $now = new DateTimeImmutable();

        if (
            !$report->context->matches('exchange.create', $this->attempt, $this->reference)
            || $report->verdict->isExpired($now)
            || $this->deadline <= $now->getTimestamp()
        ) {
            return 'deny';
        }

        if ($report->verdict->mode === EnforcementMode::Shadow) {
            return 'hold';
        }

        return match ($report->verdict->decision) {
            Decision::Allow => 'hold',
            Decision::Verify, Decision::Review => 'quote',
            Decision::Limit => 'wait',
            Decision::Block => 'deny',
        };
    }

    /**
     * Place a hold inside the order transaction after completing the network request.
     * Recheck funds and the exchange rate in that transaction, then commit or roll back both
     * changes together.
     *
     * @throws LogicException If the transaction, order identifier or hold duration is invalid.
     */
    public function hold(PDO $db, Assessment $report, string $order, int $seconds): string
    {
        if (!$db->inTransaction() || !Fields::validId($order) || $seconds < 1 || $seconds > 3600) {
            throw new LogicException('invalid_hold');
        }

        $result = $this->admission($report);

        if ($result !== 'hold') {
            return $result;
        }

        return self::query($db, 'SELECT shield_client.hold(?,?,?,?,?,?,?)', [
            $this->project, $this->reference, $this->binding, $this->claimant,
            $order, $report->verdict->expiresAt->getTimestamp(), $seconds,
        ]);
    }

    /**
     * Require an active transaction and valid project and order identifiers before invoking
     * the release procedure. Return the database status to the payment handler so it can
     * commit the release together with the corresponding order change.
     *
     * @throws LogicException If the transaction or identifiers are invalid.
     */
    public static function release(PDO $db, string $project, string $order): string
    {
        if (!$db->inTransaction() || !Fields::validId($project) || !Fields::validId($order)) {
            throw new LogicException('invalid_release');
        }

        return self::query($db, 'SELECT shield_client.release(?,?)', [$project, $order]);
    }

    /**
     * Map unavailable service, timeout, quota, stale policy and backlog to wait only when
     * the selected policy is defer. An unknown code or any other policy yields deny, keeping
     * unexpected failures outside the retry path.
     *
     * @return 'wait'|'deny'
     */
    public static function failureAction(string $policy, string $failure): string
    {
        $temporary = ['unavailable', 'timeout', 'quota', 'stale_policy', 'backlog'];

        return $policy === 'defer' && in_array($failure, $temporary, true) ? 'wait' : 'deny';
    }

    /**
     * Run a fixed reserve procedure with bound arguments and require a string outcome. An
     * absent result cannot confirm a claim or a hold.
     *
     * @param list<string|int> $values
     *
     * @throws RuntimeException If the procedure fails or omits its status.
     */
    private static function query(PDO $db, string $sql, #[\SensitiveParameter] array $values): string
    {
        $statement = $db->prepare($sql);

        if (
            !$statement
            || !$statement->execute($values)
            || !is_string($result = $statement->fetchColumn())
        ) {
            throw new RuntimeException('intent_storage');
        }

        return $result;
    }

    /**
     * Show the project identifier so an operator can identify the owning integration. Omit
     * private quote terms, claimant tokens and customer references when PHP displays the
     * intent during debugging.
     *
     * @return array{project:string}
     */
    public function __debugInfo(): array
    {
        return ['project' => $this->project];
    }

    /**
     * Prevent persistence of private quote terms and the current claimant token. Reconstruct
     * the intent from the authorized local order instead.
     *
     * @throws LogicException Always.
     */
    public function __serialize(): array
    {
        throw new LogicException('private_intent');
    }
}

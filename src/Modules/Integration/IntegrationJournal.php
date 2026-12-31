<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Integration;

use IEXExchanger\Shield\Core\Protocol\CommandSchema;
use IEXExchanger\Shield\Core\Protocol\Operation;
use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Shield;
use IEXExchanger\Shield\ShieldException;
use InvalidArgumentException;
use LogicException;
use PDO;

/**
 * Record application attempts and deliver committed events through the local PostgreSQL
 * journal. Use a stable project identifier for each access boundary and a distinct
 * stream for each independent producer.
 *
 * @phpstan-import-type AssessmentFields from Envelope
 * @phpstan-import-type RoutedAssessment from Envelope
 * @phpstan-import-type EventFields from Envelope
 */
final readonly class IntegrationJournal
{
    /**
     * Check the project and stream identifiers and require PDO exception mode before
     * retaining the connection. Reusing the caller's connection lets a journal write
     * participate in the same transaction as the business record.
     *
     * @throws InvalidArgumentException If identifiers or the PDO error mode are invalid.
     */
    public function __construct(
        /**
         * Application-owned PostgreSQL connection used by the journal procedures. The caller
         * controls transaction boundaries so recording an outcome can be atomic with its
         * business change.
         */
        private PDO $db,

        /**
         * Stable identifier that scopes attempts, recovery batches and pending outcomes.
         * Equal attempt IDs in independent projects must reconcile against separate records.
         */
        private string $project,

        /**
         * Identifier of the producer that owns the event sequence. Ordinary outcomes and
         * completed hourly windows use this stream when the database assigns their positions.
         */
        private string $stream,
    ) {
        if (
            !Fields::validId($project)
            || !Fields::validId($stream)
            || $db->getAttribute(PDO::ATTR_ERRMODE) !== PDO::ERRMODE_EXCEPTION
        ) {
            throw new InvalidArgumentException('invalid_journal_configuration');
        }
    }

    /**
     * Estimate the upper bound on chargeable units without writing or calling Shield. A
     * matching retry must reuse the same body and key. This estimate never authorizes the
     * application action.
     *
     * @param AssessmentFields $input
     *
     * @return array{state: string, max_units: 0|1}
     */
    public function preflight(#[\SensitiveParameter] array $input, string $route): array
    {
        [, $scope] = $this->initial($input, $route);
        $state = $this->query('SELECT shield_client.check_state(?,?,?,?,?,?)', $scope);
        $units = match ($state) {
            'new', 'prepared', 'transmitted' => 1,
            'applied', 'completed', 'conflict' => 0,
            default => throw new LogicException('invalid_journal_result'),
        };

        return ['state' => $state, 'max_units' => $units];
    }

    /**
     * Record an initial handler entry before deciding whether to call the API. Keep the
     * assessment features out of the reconciliation table and return the prepared input.
     *
     * @param AssessmentFields $input
     *
     * @return RoutedAssessment
     */
    public function begin(#[\SensitiveParameter] array $input, string $route): array
    {
        [$value, $scope] = $this->initial($input, $route);
        $this->query('SELECT shield_client.begin_check(?,?,?,?,?,?)', $scope);

        return $value;
    }

    /**
     * Bind a fingerprint of a prepared assessment to its attempt. Persist the returned
     * request including its timestamp and key. Check the Shield decision separately before
     * creating the protected object.
     *
     * @param AssessmentFields $input
     *
     * @return array{assessment: RoutedAssessment, idempotency_key: string}
     */
    public function beginProfile(string $profile, #[\SensitiveParameter] array $input): array
    {
        $value = ActionProfile::prepare($profile, $input);
        [, $scope] = $this->initial($value, $value['route_code']);
        [, $attemptId] = $scope;
        $digest = hash('sha256', json_encode($value, JSON_THROW_ON_ERROR));
        $state = $this->query('SELECT shield_client.bind_check(?,?,?,?,?,?,?)', [...$scope, $digest]);

        if ($state !== 'recorded') {
            throw new LogicException('invalid_journal_result');
        }

        return [
            'assessment' => $value,
            'idempotency_key' => 'req_'.hash('sha256', $this->project."\0".$attemptId),
        ];
    }

    /**
     * Read project-wide reconciliation counters after the caller's grace period. Investigate
     * late outcomes before classifying them. Missing evidence alone is insufficient for a
     * negative label.
     *
     * @return array{
     *     missing_submission: non-negative-int, missing_decision: non-negative-int,
     *     missing_outcome: non-negative-int, transport_errors: non-negative-int,
     *     pending: non-negative-int, stale_leases: non-negative-int,
     *     held: non-negative-int, recovered: non-negative-int
     * }
     */
    public function health(int $graceSeconds = 3600): array
    {
        $raw = $this->query('SELECT shield_client.journal_health(?,?)::text', [$this->project, $graceSeconds]);
        $data = json_decode($raw, true, flags: JSON_THROW_ON_ERROR);
        $fields = [
            'missing_submission',
            'missing_decision',
            'missing_outcome',
            'transport_errors',
            'pending',
            'stale_leases',
            'held',
            'recovered',
        ];
        if (!is_array($data) || count($data) !== count($fields)) {
            throw new LogicException('invalid_journal_result');
        }

        foreach ($fields as $field) {
            if (!is_int($data[$field] ?? null) || $data[$field] < 0) {
                throw new LogicException('invalid_journal_result');
            }
        }

        return $data;
    }

    /**
     * Requeue eligible records in a bounded batch. The count describes recovery work only.
     * Delivery is confirmed later by validating the API receipt.
     */
    public function recover(int $batch = 25): int
    {
        $count = $this->query('SELECT shield_client.recover_events(?,?)', [$this->project, $batch]);

        if (!ctype_digit($count) || (int) $count > $batch) {
            throw new LogicException('invalid_journal_result');
        }

        return (int) $count;
    }

    /**
     * Require an initial assessment with an attempt ID and channel. Return its payload and
     * the ordered procedure arguments for project, attempt, action, route, channel and SDK
     * version. The estimate and the recorded entry must refer to the same attempt.
     *
     * @param AssessmentFields $input
     *
     * @return array{RoutedAssessment, array{string, string, string, string, string, string}}
     */
    private function initial(#[\SensitiveParameter] array $input, string $route): array
    {
        $value = Envelope::assessment($input, $route);

        if (
            !isset($value['attempt_id'], $value['channel'])
            || ($value['step'] ?? 'initial') !== 'initial'
        ) {
            throw new InvalidArgumentException('initial_attempt_required');
        }

        $scope = [
            $this->project,
            $value['attempt_id'],
            $value['action'],
            $route,
            $value['channel'],
            $value['sdk_version'],
        ];

        return [$value, $scope];
    }

    /**
     * Record a one-based transmission number before calling Shield. Mark a failed call using
     * the same number and assign the next number to a new network attempt.
     */
    public function transmit(string $attempt, int $number, bool $error = false): void
    {
        $this->query('SELECT shield_client.transmission(?,?,?,?)', [
            $this->project, $attempt, $number, $error ? 'true' : 'false',
        ]);
    }

    /**
     * Append a business outcome in the transaction that produced it. Validate the origin
     * locally and keep transport settings outside the queued document.
     *
     * @param EventFields $event
     */
    public function enqueue(
        #[\SensitiveParameter]
        array $event,
        string $route,
        string $source = 'backend',
        ?string $evidence = null,
    ): int {
        if (!$this->db->inTransaction()) {
            throw new LogicException('event_transaction_required');
        }

        if (($event['type'] ?? null) === 'integration.window') {
            throw new InvalidArgumentException('window_requires_snapshot');
        }

        return $this->append(Envelope::event($event, $route, $this->stream, 1, $source, $evidence));
    }

    /**
     * Estimate the maximum charge for submitted attempts in a completed hour. Count an
     * uncertain submission once even if it required technical retries. Reconcile the final
     * charge against server receipts.
     *
     * @return array{
     *     starts_at: string, channel: string, attempts: int, submitted: int,
     *     technical_errors: int, retries: int, applied: int, completed: int, max_units: int
     * }
     */
    public function estimateHour(string $action, string $route, string $channel, int $hour): array
    {
        $snapshot = $this->hourWindow($action, $route, $channel, $hour, 1);
        $window = $snapshot['window'] ?? throw new LogicException('invalid_journal_result');

        return [...$window, 'max_units' => $window['submitted']];
    }

    /**
     * Queue an immutable summary for the completed UTC hour starting at the supplied Unix
     * timestamp. All application instances reporting the same route and revision must share
     * a reporting stream.
     */
    public function closeHour(string $action, string $route, string $channel, int $hour, int $version): int
    {
        return $this->append($this->hourWindow($action, $route, $channel, $hour, $version));
    }

    /**
     * Read counters for a single project, action, route, channel and UTC hour. Derive the
     * event identifier from those dimensions and the SDK release so a preview and a later
     * submission refer to the same period. Validate the counters in the assembled event.
     *
     * @return EventFields
     */
    private function hourWindow(
        string $action,
        string $route,
        string $channel,
        int $hour,
        int $version,
    ): array {
        if ($hour % 3600 !== 0) {
            throw new InvalidArgumentException('invalid_hour');
        }

        $start = gmdate('Y-m-d\TH:i:s\Z', $hour);
        $scope = [$this->project, $action, $route, $channel, Envelope::SDK_VERSION, $start];
        $raw = $this->query('SELECT shield_client.hour_counts(?,?,?,?,?,?)::text', $scope);
        $counts = json_decode($raw, true, flags: JSON_THROW_ON_ERROR);

        if (!is_array($counts) || isset($counts['starts_at']) || isset($counts['channel'])) {
            throw new LogicException('invalid_journal_result');
        }

        return Envelope::event([
            'event_id' => 'w_'.hash('sha256', implode("\0", $scope)),
            'action' => $action,
            'type' => 'integration.window',
            'policy_version' => $version,
            'occurred_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'window' => ['starts_at' => $start, 'channel' => $channel, ...$counts],
        ], $route, $this->stream, 1);
    }

    /**
     * Lease one event before sending it outside any transaction. Retain the document and
     * deterministic key until the matching receipt is committed, including after a worker
     * interruption.
     *
     * @param (Shield|array<string,Shield>) $client A shared client or a map keyed by scope.
     *
     * @throws LogicException If delivery is attempted inside a transaction.
     */
    public function deliver(#[\SensitiveParameter] Shield|array $client): string
    {
        if ($this->db->inTransaction()) {
            throw new LogicException('delivery_inside_transaction');
        }

        $lease = bin2hex(random_bytes(16));
        $raw = $this->query('SELECT shield_client.claim_event(?,?)::text', [$this->project, $lease]);
        $job = json_decode($raw, true, flags: JSON_THROW_ON_ERROR);

        if ($job === []) {
            return 'empty';
        }

        $id = $job['event_id'];
        $event = $job['event'];
        $outcome = 'permanent';
        $delay = 0;

        if (is_array($event) && ($event['event_id'] ?? null) === $id && self::safe($event)) {
            try {
                $sender = SitePolicy::sender($event, $client);
                $sender->events->send($event, 'e_'.hash('sha256', $id));
                $outcome = 'accepted';
            } catch (ShieldException $error) {
                if ($error->retryable) {
                    $outcome = 'retry';
                    $delay = (int) ceil($error->retryAfterMs / 1000);
                }
            }
        }

        return $this->query('SELECT shield_client.finish_event(?,?,?,?,?)', [
            $this->project, $id, $lease, $outcome, $delay,
        ]);
    }

    /**
     * Validate the envelope with a temporary position, then omit that position from the
     * database input. The queue assigns the final value after checking for duplicates in its
     * transaction.
     *
     * @param EventFields $value
     */
    private function append(#[\SensitiveParameter] array $value): int
    {
        if (!self::safe($value)) {
            throw new InvalidArgumentException('invalid_journal_event');
        }
        unset($value['sequence']);

        return (int) $this->query('SELECT shield_client.enqueue_event(?,?::jsonb)', [
            $this->project, json_encode($value, JSON_THROW_ON_ERROR),
        ]);
    }

    /**
     * Require the fields needed to replay the original event, then run the current event
     * validator. Refuse a stored domain or language because those settings belong to the
     * worker's connection.
     *
     * @param array<string, mixed> $event Event read from storage or awaiting insertion.
     */
    private static function safe(#[\SensitiveParameter] array $event): bool
    {
        return isset($event['event_id'], $event['type'], $event['action'], $event['policy_version'], $event['occurred_at'])
            && !array_key_exists('domain', $event) && !array_key_exists('language', $event)
            && CommandSchema::accepts(Operation::Event, $event);
    }

    /**
     * Execute a fixed journal procedure with positional parameters and read the first
     * column. A valid result is text, including when the procedure returns JSON. Missing
     * rows and unexpected result types indicate a storage error.
     *
     * @param list<string|int> $arguments Positional parameters for the journal procedure.
     */
    private function query(string $sql, #[\SensitiveParameter] array $arguments): string
    {
        $statement = $this->db->prepare($sql);
        $statement->execute($arguments);
        $value = $statement->fetchColumn();

        if (!is_string($value)) {
            throw new LogicException('invalid_journal_result');
        }

        return $value;
    }
}

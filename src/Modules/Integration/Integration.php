<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Integration;

use IEXExchanger\Shield\Core\Http\JsonDocument;
use IEXExchanger\Shield\Shield;
use InvalidArgumentException;
use PDO;
use SensitiveParameter;

/**
 * Prepare requests for workers that persist checks and outcomes before sending them. Use a
 * trusted application route or a named profile, then select a connection with the
 * permissions required by the event source.
 *
 * @phpstan-import-type AssessmentFields from Envelope
 * @phpstan-import-type RoutedAssessment from Envelope
 * @phpstan-import-type EventFields from Envelope
 */
final readonly class Integration
{
    /**
     * Available profile names mapped to pairs of action and route code. Use the profile
     * chosen by the server to prepare requests consistently across workers.
     */
    public const array ROUTES = ActionProfile::ROUTES;

    /**
     * Parse an outbox document while rejecting duplicate fields and
     * ambiguous collections. A decoded object still requires event validation
     * before it can be dispatched under a particular connection.
     *
     * @return array<string, mixed>|null Null for a malformed document.
     */
    public function decode(#[SensitiveParameter] string $json): ?array
    {
        return JsonDocument::decode($json);
    }

    /**
     * Prepare an assessment for a route selected by the server. Pass the action and its
     * signals together, then store the returned document with the key for this step. A retry
     * should send that saved document even if the installed SDK has changed.
     *
     * @param AssessmentFields $assessment
     *
     * @return RoutedAssessment
     *
     * @throws InvalidArgumentException If the action and route do not match.
     */
    public function assessment(#[\SensitiveParameter] array $assessment, string $route): array
    {
        return Envelope::assessment($assessment, $route);
    }

    /**
     * Prepare a versioned outcome for an application-managed outbox. Supply the
     * authenticated source, stable stream identifier and position assigned by the producer.
     * Keep the resulting event, including its original time and evidence reference, intact
     * across delivery attempts.
     *
     * @param EventFields $event
     *
     * @return EventFields
     *
     * @throws InvalidArgumentException If the resulting event context is inconsistent.
     */
    public function event(
        #[\SensitiveParameter]
        array $event,
        string $route,
        string $stream,
        int $sequence,
        string $source = 'backend',
        ?string $evidence = null,
    ): array {
        return Envelope::event($event, $route, $stream, $sequence, $source, $evidence);
    }

    /**
     * Build an assessment for a named entry point using locally derived visitor references.
     * Select the profile in the application and supply its required actor and action data.
     * The result is ready to persist with the request key before calling assess().
     *
     * @param AssessmentFields $input
     *
     * @return RoutedAssessment
     *
     * @throws InvalidArgumentException If the input cannot be used for this profile.
     */
    public function prepare(string $profile, #[\SensitiveParameter] array $input): array
    {
        return ActionProfile::prepare($profile, $input);
    }

    /**
     * List the field names still needed by a named profile. Use the list
     * to diagnose incomplete integration data without logging the
     * submitted values. An empty list covers presence checks only. Call
     * prepare() to validate the route, action and signal values together.
     *
     * @param AssessmentFields $input Partial input before checking required profile fields.
     *
     * @return list<string>
     *
     * @throws InvalidArgumentException If the server selected an unknown profile.
     */
    public function missingProfileFields(string $profile, #[\SensitiveParameter] array $input): array
    {
        return ActionProfile::missingProfileFields($profile, $input);
    }

    /**
     * Open the local journal on the application's PostgreSQL connection with
     * PDO exceptions enabled. Keep the project identifier stable and assign
     * each independent event producer a distinct stream. Enqueue outcomes in
     * the transaction that records the corresponding business change.
     *
     * @throws InvalidArgumentException If identifiers or the PDO error mode are invalid.
     */
    public function journal(PDO $db, string $project, string $stream): IntegrationJournal
    {
        return new IntegrationJournal($db, $project, $stream);
    }

    /**
     * Create a short-lived session reference only when the application
     * has approved the observation. Pass a server-issued nonce and Unix
     * times in seconds. Omit the signal when the result is null and keep
     * a separate durable reference for any unfinished operation.
     */
    public function session(
        bool $approved,
        #[SensitiveParameter]
        string $key,
        string $site,
        #[SensitiveParameter]
        string $nonce,
        int $issuedAt,
        int $now,
    ): ?string {
        return SitePolicy::session($approved, $key, $site, $nonce, $issuedAt, $now);
    }

    /**
     * Choose the connection that will deliver an event. Supply one shared connection or a
     * map keyed by the source scope returned first by scopes(). A missing entry in the map
     * stops delivery so the worker cannot silently use a different producer's credentials.
     *
     * @param EventFields $event
     * @param array<string, Shield>|Shield $clients
     */
    public function sender(
        #[SensitiveParameter]
        array $event,
        #[SensitiveParameter]
        array|Shield $clients,
    ): Shield {
        return SitePolicy::sender($event, $clients);
    }

    /**
     * List the permissions the application needs to submit this event under its declared
     * source. The first scope identifies the producer. A local denial requires an additional
     * permission. An empty result means the source and event cannot be routed together.
     *
     * @param EventFields $event
     *
     * @return list<string>
     */
    public function scopes(#[SensitiveParameter] array $event): array
    {
        return SitePolicy::scopes($event);
    }
}

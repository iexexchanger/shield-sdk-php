# Shield integration guide

[Quick start](../README.md) · [Operations and permissions](api.md) · [Executable examples](../examples/README.md)

## Bind one connection

Use `Shield::connect(...)` to pass settings directly from your application. The [connection example](../README.md#connect) uses `apiKey`, `baseUrl`, `policyVersion` and `mode`. For a domain-bound key, also supply `domain`.

### Optional environment settings

`Shield::fromEnvironment()` reads server settings once. Supply a trusted settings map to isolate a particular site. A supplied map replaces the process environment completely. Construct another client for reports or when the policy revision changes.

| Setting | Value |
| --- | --- |
| `SHIELD_URL` | Exact HTTPS URL ending in `/s/` and the 64-character route from the dashboard. Omit the trailing slash and `/v1`. |
| `SHIELD_API_KEY` | Private key for that route and grant. Keep both values out of logs, traces and client-side code. |
| `SHIELD_MODE` | `shadow` or `enforce` for the protected action. Keep separate clients for actions with different modes. |
| `SHIELD_POLICY_VERSION` | Active positive decimal revision, for example `3`. |
| `SHIELD_DOMAIN` | Optional domain of the calling site. Set it for a domain-bound grant. It is independent of the email domain. |
| `SHIELD_LANGUAGE` | Optional `en` or `ru`. A per-call override only affects that request. Use stable codes for logic. |
| `SHIELD_ENVIRONMENT` | Defaults to `live`. Only isolated test grants use `test`. |

All requests use Guzzle 8. The SDK creates a cURL handler once per connection. Set `SHIELD_CA` to the path of your private CA bundle when the service uses a local certificate. TLS verification stays enabled.

For a deterministic unit test, pass a dedicated `GuzzleHttp\Client` with a `MockHandler` as `http` to either connection factory. The SDK applies its deadline, redirect policy and response size cap to each call. Keep the handler stack private to this client. Middleware can read credentials and must never log the URL or payload, change the destination or repeat a request independently.

## Prepare a repeatable assessment

`screen()` combines supplied signals in one call to `assess`. Without a context, the SDK uses `auth.register`, channel `api`, the current time and a new random attempt ID. That ID also identifies the flow, the temporary guest session and the default operation key. Provide the real actor and flow when available. The SDK never guesses a device or an account.

When the process must recover after a timeout or restart, prepare the payload once. This example assumes a registration form with an existing server session. Its mailbox stays on your server.

```php
$checks = $shield->checks;
$attempt = $checks->prepareScreen(
    email: $shield->mail->features($email, $projectSecret),
    context: [
        'channel' => 'web',
        'flow_id' => $registrationId,
        'actor' => [
            'type' => 'guest',
            'session_ref' => $opaqueSessionReference,
        ],
    ],
);
$stepId = $attempt['attempt_id'];
```

Persist the attempt, key, language and policy revision before dispatch. Restore those values for each retry. Keep the original field order and timestamps. The server checks request age and can require additional evidence, such as a transition ticket.

```php
$report = $checks->assess($attempt, $stepId);
```

A string in `email` or `ip` requests raw submission. If either field lacks permission, stop and review the grant. There is no automatic fallback. To avoid raw IP submission, pass the result of `network->extract()` as `ip`. Use `mail->features()` for private email checks. A prepared document with raw fields needs the same safeguards as the original addresses.

## Protect one action

1. Derive the action, channel, attempt, flow, step and timestamp on the server. Resolve a public IP only through your trusted proxy configuration. Ignore request-supplied site or policy settings.
2. Use `$shield->mail->features($address, $salt)` locally. Supply a separate random project secret of at least 32 bytes. Persist the resulting features with the request. Never send the raw mailbox or the secret as a reference.
3. Save the exact payload, revision and operation key before sending. A key starts with a letter or digit and contains up to 80 ASCII letters, digits, underscores or hyphens. Use a new key for every new step or event.
4. Call `$shield->checks->assess($attempt, $stepId)`. Apply `$report->verdict->permits(new DateTimeImmutable())` before the transaction commits. Expired results stop both modes. In `shadow` the site's local policy decides. In `enforce` a current allow is also required.
5. Persist a confirmed outcome with the business transaction and send it after commit via `$shield->events->send($event, $eventKey)`. Link it using `$report->id`. Reuse the same event and key for delivery retries.

A successful email or IP inspection provides an observation only. A null risk score means the operation was not assessed. Keep detailed evidence private and return a neutral response to the visitor.

## Recover a failed request

A timeout, an unclassified gateway failure or a `commit_unknown` response leaves the operation unresolved. A later refusal can occur before Shield looks up the original key. The SDK keeps `reconcile` as the recovery action across automatic retries and reports the latest HTTP status and delay. For retries in separate processes, store the unresolved state alongside the original request until a matching receipt arrives.

Catch `ShieldException` at the application boundary. Inspect `status`, `retryable`, `userMessage` and `recoveryAction()` without logging the raw response. A technical error cannot authorize a transaction.

| Action | Application responsibility |
| --- | --- |
| `deny` | Stop. Inspect grant, quota or input. Check `quotaExhausted()` before scheduling another attempt. |
| `refresh` | Refresh the active policy and prepare a new operation under that revision. |
| `reconcile` | Check the outstanding attempt. Retry the same step with unchanged bytes and key if recovery calls for it. |
| `wait` | Defer only when `recoveryAction('defer')` permits it. Respect the wait interval. |

Transport `retryAfterMs` is in milliseconds. A business limit uses `retryAfterSeconds` in seconds. The default deadline is 3,000 ms with zero retries. Up to two retries share the same 100–10,000 ms deadline.

## Read a consistent report

Use the reporting key with `$shield->reports->catalog()` to discover available methods. Supply RFC 3339 timestamps for the inclusive `from` and exclusive `to` bounds. Count `attempt` for initial checks or `assessment` to include follow-ups. A projected time series contains just the requested `include` sections. Omitted sections are unknown.

`pages()` iterates attempts, campaigns, time series and breakdowns while checking cursor progress and snapshot continuity. For `changes()`, save each cursor after its records commit. Preserve version identifiers as strings.

Create an export using a dedicated operation key without pagination fields. Poll `status()` before `download()`. The SDK checks length and digest and returns a binary string with the original compression. Use another persisted key to cancel a job.

See [Architecture](architecture.md) for the request lifecycle and module boundaries.

## Follow a decision

Commit the application change and its outbox event together. Send that event with a stable key from a worker that has permission for the event source. A retry uses the stored event, including its original timestamp. Mark only the confirmed event ID as delivered.

```php
$receipt = $publisher->events->send($savedEvent, $eventKey);
$confirmedId = $receipt->eventId;
```

Use a separate `Shield` connection with report permissions to read the decision after delivery. Each timeline entry carries its own assessment ID. The list spans the whole attempt and can include operator feedback or other steps.

```php
$detail = $reader->reports->assessment($assessmentId);

foreach ($detail->timeline as $entry) {
    if ($entry->assessmentId !== $detail->assessmentId) {
        continue;
    }

    printf("%s %s\n", $entry->at->format(DATE_ATOM), $entry->type);
}
```

For a daily reconciliation, compare `$summary->current->coverage->assessed` with the application's ledger for the same period and counting unit. Keep `$summary->snapshot->dataUntil` as the completeness cutoff. Use `$summary->snapshot->document()` only for a private reconciliation that needs the complete wire fields. The document can include customer activity.

A paginated report exposes `items` and `nextCursor`. A change feed also exposes `hasMore`. Advance its cursor only after saving the entire page. An export returns an `ExportJob` with `exportId` and `status`. Read `manifest` once the file is ready. The SDK checks the decoded length and SHA-256 before returning bytes from `download()`.

# Inside the PHP SDK

[Quick start](../README.md) · [Operations](api.md) · [Application workflows](workflows.md)

## One connection, one grant

`Shield::connect` accepts named arguments. `Shield::fromEnvironment` reads a complete settings map or the server environment. Both factories validate the same settings and return a read-only `Shield` instance. Reuse that instance for the matching project, credential, revision and mode. Construct a separate instance for a reporting grant.

`Shield::local()` returns `LocalShield`. Its check, mail, report, event and diagnostics tools share the corresponding offline implementations with a connected instance. A queue producer can prepare a document without any ability to submit it. Store the document and its step key. A separate worker can load the correct grant at dispatch time.

## Where to make a change

| Area | Owns |
| --- | --- |
| `src/Shield.php` and `src/LocalShield.php` | Assemble the public modules and their capabilities |
| `src/Modules/Checks` | Prepare an action, validate the returned evidence and interpret a decision |
| `src/Modules/Mail` and `Network` | Derive local features and handle mail delivery policy |
| `src/Modules/Events`, `Diagnostics` and `Integration` | Reconcile outcomes, snapshots and application journals |
| `src/Modules/Reports` and `Exports` | Validate queries, page through a consistent report and check a downloaded export |
| `src/Modules/Registration`, `Exchange` and `Webhooks` | Manage local sessions, reserve intents and incoming messages |
| `src/Core/Configuration` | Load trusted settings and isolate private credentials |
| `src/Core/Protocol` | Prepare one request, select a contract operation and verify the receipt |
| `src/Core/Http` | Enforce a shared deadline, bound transfers and classify service failures |

Keep related models and validation next to their module. The generated operation enum owns the allowed routes and success statuses. Application code imports `Shield`, `ShieldException` and the public types it uses. The classes under `Core` implement the protocol and can change independently.

## Trace a registration

1. `$shield->checks->screen(...)` combines one or two input signals into a single attempt. For recovery across processes, split this into `prepareScreen` and `assess`.
2. The protocol validates the fields, chooses the operation key and serializes once. A retry builds a fresh HTTP request with the same bytes, language and key.
3. `DeliveryPipeline` uses a single monotonic deadline across attempts. `GuzzleTransport` creates a new PSR-7 request and bounded response sink for every call to Guzzle 8. `ResponseDecoder` checks the HTTP status, contract version and response body before returning the document. See [connection settings](workflows.md#bind-one-connection).
4. The receipt must match the submitted attempt and configured policy. An invalid reply throws `ShieldException`. A valid denial is a completed `Assessment`.
5. The application checks `$report->verdict->permits(new DateTimeImmutable())` immediately before committing the action. Record its outcome in that transaction, then deliver the event after commit.

Run [the source tests](../examples/README.md#verify-a-source-checkout) after changing a module. Include a rejected input, a matching receipt and a mismatched receipt in tests for a new network operation.

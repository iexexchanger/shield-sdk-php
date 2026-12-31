<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Protocol;

use IEXExchanger\Shield\Core\Configuration\Settings;
use IEXExchanger\Shield\Core\Validation\Fields;
use IEXExchanger\Shield\Modules\Checks\Assessment;
use IEXExchanger\Shield\Modules\Checks\AssessmentParser;
use IEXExchanger\Shield\Modules\Exports\ExportReceipt;
use IEXExchanger\Shield\Modules\Mail\MailNodePolicy;
use IEXExchanger\Shield\Modules\Reports\SnapshotValidator;
use IEXExchanger\Shield\ShieldException;
use SensitiveParameter;

/**
 * Bind a successful response to the exact request that reached Shield.
 *
 * Commands, analytics, policy updates and diagnostics have different
 * acknowledgement formats. Resolve that difference before returning a
 * typed result or a verified document to a module.
 *
 * @internal
 */
final class Receipt
{
    /**
     * Use the serialized request as the authority for echoed fields.
     * A caller may reuse an input array or mutate a referenced value
     * while an injected HTTP handler is waiting for its response.
     *
     * @param array<string, mixed> $document Strictly decoded JSON response.
     *
     * @return array<string, mixed>|Assessment|MailNodePolicy
     *
     * @throws ShieldException If the response does not confirm this operation.
     */
    public static function verify(
        #[SensitiveParameter]
        Request $request,
        #[SensitiveParameter]
        array $document,
        #[SensitiveParameter]
        Settings $settings,
    ): array|Assessment|MailNodePolicy {
        $operation = $request->operation;
        $language = $request->language;

        if ($request->reportName !== null) {
            if (!SnapshotValidator::valid($request->reportName, $request->fields(), $document)) {
                throw new ShieldException('invalid_response', language: $language);
            }

            if ($operation === Operation::ReportsExportsDownload) {
                return ['file' => ExportReceipt::download($document, $language)];
            }

            return $document;
        }

        if ($operation === Operation::MailPolicy) {
            return MailNodePolicy::fromResponse($request->fields()['node_ref'], $document, $language);
        }

        if ($operation === Operation::AcknowledgeMailPolicy || $operation === Operation::SubmitSiteDiagnostics) {
            return self::acknowledge($request, $document);
        }

        if (!CommandReceipt::accepts($operation, $document, $language, $settings->policyVersion)) {
            throw new ShieldException('invalid_response', language: $language);
        }

        return match ($operation) {
            Operation::Assess => AssessmentParser::parse($request->fields(), $document, $settings->mode, $language),
            Operation::Event => self::acknowledge($request, $document),
            Operation::EmailCheck, Operation::IPCheck => $document,
            default => throw new ShieldException('invalid_response', language: $language),
        };
    }

    /**
     * Confirm only the operation named in the request. A policy receipt
     * identifies a node and revision. An event identifies the outbox item
     * that can be marked complete. Diagnostic receipts contain only a flag.
     *
     * @param array<string, mixed> $document Decoded acknowledgement.
     *
     * @return array<string, mixed> The original receipt for audit or outbox storage.
     */
    private static function acknowledge(
        #[SensitiveParameter]
        Request $request,
        #[SensitiveParameter]
        array $document,
    ): array {
        $input = $request->fields();
        $accepted = match ($request->operation) {
            Operation::SubmitSiteDiagnostics => $document === ['accepted' => true],
            Operation::Event => ($document['code'] ?? null) === 'event_accepted'
                && Fields::validId($input['event_id'] ?? null)
                && ($document['event_id'] ?? null) === $input['event_id'],
            Operation::AcknowledgeMailPolicy => count($document) === 3
                && ($document['acknowledged'] ?? null) === true
                && ($document['node_ref'] ?? null) === $input['node_ref']
                && ($document['version'] ?? null) === $input['version'],
            default => false,
        };

        if (!$accepted) {
            throw new ShieldException('invalid_ack', language: $request->language);
        }

        return $document;
    }
}

<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Core\Protocol;

use IEXExchanger\Shield\Core\Configuration\Settings;
use IEXExchanger\Shield\Modules\Diagnostics\LocalDiagnostics;
use IEXExchanger\Shield\Modules\Integration\Envelope;
use IEXExchanger\Shield\Modules\Reports\QueryValidator;
use IEXExchanger\Shield\ShieldException;
use SensitiveParameter;

/**
 * Turn each supported operation into a validated, repeatable request.
 *
 * Commands inherit server-owned project settings. A report is scoped by
 * its query and a diagnostic by its aggregate snapshot. Keeping these
 * paths separate prevents accidental changes to an operation's payload.
 *
 * @internal
 */
final readonly class RequestFactory
{
    /**
     * Capture trusted configuration for one project. The factory holds
     * no submitted fields, keys or other request-specific state.
     */
    public function __construct(private Settings $settings)
    {
    }

    /**
     * Resolve the operation's language and validate input before encoding.
     * Rejected input must never reach a user-provided HTTP factory.
     *
     * @param array<string, mixed> $input Fields submitted by the calling module.
     *
     * @throws ShieldException If the command, query, snapshot or key is invalid.
     */
    public function prepare(
        Operation $operation,
        #[SensitiveParameter]
        array $input,
        ?string $key,
        ?string $override,
    ): Request {
        $language = $this->settings->resolveLanguage($override);

        if ($operation === Operation::SubmitSiteDiagnostics) {
            if (!(new LocalDiagnostics())->valid($input)) {
                throw new ShieldException('invalid_payload', language: $language);
            }

            return new Request($operation, $input, null, $language);
        }

        $report = $operation->reportName();

        if ($report !== null) {
            $input += ['language' => $language];

            if (!QueryValidator::valid($report, $input)) {
                throw new ShieldException('invalid_payload', language: $language);
            }

            return new Request($operation, $input, $key, $input['language']);
        }

        $fields = $this->command($operation, $input, $override ?? $this->settings->language);

        if (!CommandSchema::accepts($operation, $fields)) {
            throw new ShieldException('invalid_payload', language: $language);
        }

        /*
         * The offline schema can validate a single signal group. A worker
         * restoring a complete assessment needs all original bindings.
         * Filling in missing values here would create a different attempt.
         */
        if ($operation === Operation::Assess && !isset(
            $fields['action'],
            $fields['attempt_id'],
            $fields['flow_id'],
            $fields['channel'],
            $fields['actor'],
            $fields['occurred_at'],
        )) {
            throw new ShieldException('invalid_payload', language: $language);
        }

        return new Request($operation, $fields, $key, $language);
    }

    /**
     * Detach untrusted top-level fields before assignment. An explicit
     * PHP reference to a form variable must never let this operation
     * overwrite another request. Preserve the nested recipient domain
     * and the original policy revision on a historical event.
     *
     * @param array<string, mixed> $fields Operation-specific command fields.
     *
     * @return array<string, mixed> Command with authoritative site context.
     */
    private function command(
        Operation $operation,
        #[SensitiveParameter]
        array $fields,
        ?string $language,
    ): array {
        unset($fields['language'], $fields['domain']);

        if ($this->settings->domain !== null) {
            $fields['domain'] = $this->settings->domain;
        }

        if (in_array($operation, [Operation::MailPolicy, Operation::AcknowledgeMailPolicy], true)) {
            return $fields;
        }

        if ($language !== null) {
            $fields['language'] = $language;
        }

        if ($operation === Operation::Assess && !array_key_exists('sdk_version', $fields)) {
            $fields['sdk_version'] = Envelope::SDK_VERSION;
        }

        if ($operation !== Operation::Event) {
            unset($fields['policy_version']);
            $fields['policy_version'] = $this->settings->policyVersion;
        }

        return $fields;
    }
}

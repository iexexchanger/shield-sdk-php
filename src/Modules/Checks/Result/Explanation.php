<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Checks\Result;

/**
 * Language-specific text and language-independent reasons for one result.
 * Use reason codes for application logic. Escape translated text at the
 * point of display and keep internal diagnostics out of public forms.
 */
final readonly class Explanation
{
    /**
     * Translations can change between reads of the same assessment.
     * The absence of individual messages does not invalidate the codes.
     *
     * @param string $language Language confirmed by the response.
     * @param string $message Summary supplied by the service.
     * @param list<string> $reasonCodes Ordered machine-readable reasons.
     * @param list<string>|null $reasonMessages Detailed translations when supplied.
     */
    public function __construct(
        public string $language,
        public string $message,
        public array $reasonCodes,
        public ?array $reasonMessages,
    ) {
    }
}

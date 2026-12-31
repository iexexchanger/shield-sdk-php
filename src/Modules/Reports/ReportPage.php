<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use SensitiveParameter;

/**
 * Represent one page of a frozen report. All items have the type selected by the
 * operation, including when the requested period produced no rows.
 *
 * @template Row of object
 */
final readonly class ReportPage
{
    /**
     * Associate the records with the snapshot that produced them. A continuation
     * token is meaningful only for the same query and the same reporting connection.
     *
     * @param list<Row> $items
     */
    private function __construct(
        /**
         * Metadata for this read, including the identity shared across pages.
         * The iterator verifies that identity before exposing each continuation.
         */
        public ReportSnapshot $snapshot,

        /**
         * Records in server order. Each row carries the measurements for the
         * specific report requested by the caller.
         */
        public array $items,

        /**
         * Opaque continuation for the same frozen snapshot. Null means the
         * reader has reached the final page and can finish the current traversal.
         */
        public ?string $nextCursor,
    ) {
    }

    /**
     * Map every validated record using the row constructor chosen by the operation.
     * Conversion runs before the iterator yields a page, so a consumer receives the
     * entire batch together with the cursor it can commit after processing.
     *
     * @template Item of object
     *
     * @param array<string, mixed> $data
     * @param callable(array<string, mixed>): Item $map
     *
     * @return self<Item>
     *
     * @internal Called by the paginated report methods after validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data, callable $map): self
    {
        return new self(
            snapshot: ReportSnapshot::fromValidated($data),
            items: array_map($map, array_values($data['items'])),
            nextCursor: $data['next_cursor'] ?? null,
        );
    }
}

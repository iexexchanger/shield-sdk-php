<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports;

use IEXExchanger\Shield\Modules\Reports\Result\ReportChange;
use SensitiveParameter;

/**
 * Represent a batch of ordered publications for incremental synchronization. Its durable
 * cursor belongs to the change feed and cannot continue a paged report snapshot.
 */
final readonly class ChangePage
{
    /**
     * Keep the batch and its checkpoint together so an application can process every change
     * before advancing its durable position.
     *
     * @param list<ReportChange> $items
     */
    private function __construct(
        /**
         * Metadata for the read that returned these changes. The cursor remains the durable
         * position across later read snapshots.
         */
        public ReportSnapshot $snapshot,

        /**
         * Publications in ascending version order. An empty list means there is no new
         * change after the supplied checkpoint.
         */
        public array $items,

        /**
         * Whether another batch is already available. A false value completes this read
         * cycle while allowing future polling.
         */
        public bool $hasMore,

        /**
         * Checkpoint after the final publication. An idle initial read can return null,
         * while an idle resumed read can echo its previous cursor.
         */
        public ?string $nextCursor,
    ) {
    }

    /**
     * Map the complete validated batch in service order. Preserve a returned cursor on an
     * idle page to let the worker resume at the same position.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            snapshot: ReportSnapshot::fromValidated($data),
            items: array_map(ReportChange::fromValidated(...), array_values($data['items'])),
            hasMore: $data['has_more'],
            nextCursor: $data['next_cursor'] ?? null,
        );
    }
}

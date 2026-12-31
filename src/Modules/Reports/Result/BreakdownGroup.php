<?php

declare(strict_types=1);

namespace IEXExchanger\Shield\Modules\Reports\Result;

use SensitiveParameter;

/**
 * Describe a dimension group or the combined remainder of a breakdown. An unknown value and
 * a collection of smaller known groups represent separate populations.
 */
final readonly class BreakdownGroup
{
    /**
     * Associate the count with its group kind and any returned dimension labels. Keep both
     * labels when a query groups by two dimensions.
     *
     * @param array<string, string> $values
     */
    private function __construct(
        /**
         * Type of the group. Value identifies named dimensions, other combines smaller
         * groups and unknown covers missing dimension data.
         */
        public string $kind,

        /**
         * Number of records assigned to the group using this report's counting unit. One
         * record contributes to a single group.
         */
        public int $count,

        /**
         * Labels keyed by dimension name. Use the requested grouping order when displaying
         * them. Aggregate groups can have no labels.
         */
        public array $values,
    ) {
    }

    /**
     * Use the named dimension map supplied for a value group. The server can omit this map
     * for the aggregated other and unknown groups.
     *
     * @param array<string, mixed> $data
     *
     * @internal Called after response validation.
     */
    public static function fromValidated(#[SensitiveParameter] array $data): self
    {
        return new self(
            kind: $data['kind'],
            count: $data['count'],
            values: $data['values'] ?? [],
        );
    }
}

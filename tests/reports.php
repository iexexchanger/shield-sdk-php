<?php

declare(strict_types=1);

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use IEXExchanger\Shield\Modules\Reports\QueryValidator;
use IEXExchanger\Shield\Modules\Reports\ReportSummary;
use IEXExchanger\Shield\Modules\Reports\SnapshotValidator;
use IEXExchanger\Shield\Modules\Reports\SummaryQuery;
use IEXExchanger\Shield\Shield;
use IEXExchanger\Shield\ShieldException;

require_once __DIR__.'/../vendor/autoload.php';

$pair = json_decode(
    file_get_contents(__DIR__.'/fixtures/api/examples/reports.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);
$query = $pair['request'];
$snapshot = $pair['response'];
$meta = array_intersect_key(
    $snapshot,
    array_flip(['schema_version', 'snapshot_id', 'as_of', 'data_until', 'accuracy', 'language']),
);
$fixture = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/report-details-contract.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);
$att = $meta + [
    'items' => [['attempt_id' => 'first'] + $fixture['assessment']],
    'next_cursor' => str_repeat('d', 128),
];
$final = $meta + ['items' => [['attempt_id' => 'last'] + $fixture['assessment']]];
$wrong = $snapshot;
$wrong['risk_bands']['R1']++;
/*
 * Distinguish counter mismatches from valid empty reports. A complete response must
 * account for the entire requested window.
 */
$unavailable = [
    'eligible' => null,
    'ratio' => null,
    'ratio_reason' => 'inconsistent_windows',
    'inconsistent' => true,
    'reconciled_eligible' => 800,
    'reconciled_assessed' => 960,
];

foreach ([
    [$unavailable, true],
    [['ratio' => 1.01], false],
    [['inconsistent' => true], false],
    [['ratio_reason' => 'incomplete_windows'], false],
    [['reconciled_eligible' => -1] + $unavailable, false],
] as [$counts,$expected]) {
    $sample = ['coverage' => $counts + $snapshot['coverage']] + $snapshot;
    if (SnapshotValidator::valid('summary', ['language' => 'ru'], $sample) !== $expected) {
        throw new LogicException('Неверная проверка доли покрытия');
    }
}
$file = "count\n960\n";
$export = $meta + [
    'export_id' => str_repeat('e', 64),
    'status' => 'ready',
    'format' => 'csv',
    'expires_at' => '2027-01-01T00:00:00Z',
    'bytes' => strlen($file),
    'rows' => 1,
    'encoding' => 'identity',
    'sha256' => hash('sha256', $file),
    'data_base64' => base64_encode($file),
];
$requests = [];
$stack = HandlerStack::create(new MockHandler(array_map(
    static fn (array $body): Response => new Response(
        200,
        ['X-Shield-Contract' => '2.0', 'Content-Type' => 'application/json'],
        json_encode($body, JSON_THROW_ON_ERROR),
    ),
    [
        $snapshot,
        $att,
        $final,
        $wrong,
        $att,
        ['snapshot_id' => 'switched'] + $final,
        $export,
        ['data_base64' => 'QQ=='] + $export,
    ],
)));
$stack->push(Middleware::history($requests));
$shield = Shield::connect(
    apiKey: str_repeat('k', 48),
    baseUrl: 'https://api.example/s/'.str_repeat('c', 64),
    environment: 'test',
    domain: 'private.example',
    policyVersion: 1,
    language: 'ru',
    http: new GuzzleClient(['handler' => $stack]),
);
$reports = $shield->reports;
$window = ['from' => $query['from'], 'to' => $query['to']];
$typed = new SummaryQuery(
    $query['from'],
    $query['to'],
    timezone: $query['timezone'],
    filters: $query['filters'],
    include: $query['include'],
);
$summary = $reports->summary($typed, 'summary_1');
if (
    $summary->snapshot->document() !== $snapshot
    || $summary->snapshot->snapshotId !== $snapshot['snapshot_id']
    || $summary->current->coverage->assessed !== $snapshot['coverage']['assessed']
    || $summary->previous->coverage->ratio !== $snapshot['previous']['coverage']['ratio']
    || $summary->current->application->pending !== $snapshot['application']['pending']
    || $summary->current->outcomes->confirmedAbuse !== $snapshot['outcomes']['confirmed_abuse']
) {
    throw new LogicException('Ошибка синхронизации сводки');
}
$savedCursor = str_repeat('a', 128);
$resume = $window + ['cursor' => &$savedCursor];
$pages = iterator_to_array($reports->pages('attempts', $resume));
if ($savedCursor !== str_repeat('a', 128)) {
    throw new LogicException('The iterator mutated a caller-owned checkpoint.');
}
if (
    $pages[0]->nextCursor !== str_repeat('d', 128)
    || $pages[1]->nextCursor !== null
    || [$pages[0]->items[0]->attemptId, $pages[1]->items[0]->attemptId] !== ['first', 'last']
) {
    throw new LogicException('Потеряна страница');
}

foreach ([
    static fn (): ReportSummary => $reports->summary($typed),
    static fn (): array => iterator_to_array($reports->pages('attempts', $window)),
] as $operation) {
    try {
        $operation();

        throw new LogicException('Несогласованный снимок принят');
    } catch (ShieldException $e) {
        if ($e->getMessage() !== 'invalid_response') {
            throw $e;
        }
    }
}
if ($shield->exports->download(str_repeat('e', 64)) !== $file) {
    throw new LogicException('Искажены байты выгрузки');
}

try {
    $shield->exports->download(str_repeat('e', 64));

    throw new LogicException('Не проверена сумма файла');
} catch (ShieldException $e) {
    if ($e->getMessage() !== 'invalid_response') {
        throw $e;
    }
}

/*
 * Every individual filter fits its limit. JSON escaping can still push the combined
 * payload over the transport budget.
 */
$dimensions = [
    'action', 'stage', 'step', 'channel', 'route', 'mode', 'sdk_version',
    'scale_version', 'policy_version', 'decision', 'applied_decision',
    'outcome', 'category', 'provider', 'network',
];
$values = array_map(static fn (int $id): string => str_repeat('"', 126).$id, range(1, 20));
$large = $window + [
    'language' => 'ru',
    'filters' => array_fill_keys($dimensions, $values),
];
if (!QueryValidator::valid('summary', $large)
    || strlen(json_encode($large, JSON_THROW_ON_ERROR)) <= 65_536) {
    throw new LogicException('Проверка должна достигнуть границы размера тела запроса');
}

foreach ([
    ['summary', $large],
    ['../assess', []],
    ['attempts', ['profile' => 'another'] + $window],
    ['summary', ['to' => '2028-12-27T00:00:00Z'] + $window],
    ['attempts', ['page_size' => 201] + $window],
    ['summary', ['filters' => ['email' => ['private@example.test']]] + $window],
    ['summary', ['filters' => ['network' => [' 192.0.2.1 ']]] + $window],
    ['summary', ['filters' => ['route' => ["a\u{0085}b"]]] + $window],
    ['registrations', ['basis' => 'all'] + $window],
    ['mail', ['unit' => 'assessment'] + $window],
    ['usage', ['filters' => ['action' => ['auth.register']]] + $window],
    [
        'exports/create',
        ['report' => 'usage', 'format' => 'csv', 'filters' => ['action' => ['auth.register']]] + $window,
    ],
    ['breakdown', ['group_by' => ['action', 'stage', 'mode']] + $window],
] as [$name,$fields]) {
    try {
        match ($name) {
            '../assess' => iterator_to_array($reports->pages($name, $fields)),
            'exports/create' => $shield->exports->create('usage', $fields, 'csv', 'invalid_export'),
            default => $reports->$name($fields),
        };

        throw new LogicException('Запрос не отклонён до сети');
    } catch (ShieldException $e) {
        if ($e->getMessage() !== 'invalid_payload') {
            throw $e;
        }
    }
}
$first = $requests[0]['request'];
if (count($requests) !== 8 || $first->getUri()->getPath() !== '/s/'.str_repeat('c', 64).'/v1/reports/summary'
    || json_decode((string)$first->getBody(), true) != $query + ['language' => 'ru']
    || $first->getHeaderLine('Idempotency-Key') !== 'summary_1'
    || $first->getHeaderLine('Accept-Language') !== 'ru'
    || json_decode((string)$requests[2]['request']->getBody(), true)['cursor'] !== str_repeat('d', 128)
    || $requests[1]['request']->getHeaderLine('Idempotency-Key') === $requests[2]['request']->getHeaderLine('Idempotency-Key')) {
    throw new LogicException('Неверная изоляция запросов статистики');
}

/*
 * Object versions are decimal strings on the wire. Avoid integer or floating-point
 * coercion when comparing large values.
 */
$change = $fixture['change'];
$versions = $fixture['invalid_versions'];
$validateChange = static function (array $row) use ($fixture): bool {
    return SnapshotValidator::valid(
        'changes',
        ['language' => 'ru'],
        $fixture['metadata'] + ['items' => [$row], 'has_more' => false, 'next_cursor' => $row['cursor']],
    );
};

foreach (['feedback', 'incident', 'assessment', 'outcome', 'deleted'] as $kind) {
    if (!$validateChange(['operation' => $kind] + $change)) {
        throw new LogicException('Потеряно изменение '.$kind);
    }
}

foreach ($versions as $invalid) {
    if ($validateChange(['object_version' => $invalid] + $change)) {
        throw new LogicException('Принята недействительная версия объекта');
    }
}

/*
 * An idle page can retain the previous cursor. A nonempty page must advance it and end
 * on the last returned event.
 */
$firstChange = [
    'cursor' => 'b5818b5c-ac6e-4dbf-8d80-22fb79b96dcf',
    'object_version' => '9',
] + $change;
$secondChange = [
    'cursor' => 'c5818b5c-ac6e-4dbf-8d80-22fb79b96dcf',
    'object_version' => '9223372036854775806',
] + $change;
$resume = ['cursor' => 'd5818b5c-ac6e-4dbf-8d80-22fb79b96dcf', 'language' => 'ru'];

foreach ([
    [[], false, $resume['cursor'], true],
    [[], true, $resume['cursor'], false],
    [[], false, $change['cursor'], false],
    [[$firstChange, $secondChange, $change], true, $change['cursor'], true],
    [[$firstChange, ['object_version' => '10'] + $change], false, $change['cursor'], true],
    [[['object_version' => '10'] + $change, $firstChange], false, $firstChange['cursor'], false],
    [[$change, $secondChange], false, $secondChange['cursor'], false],
    [
        [$secondChange, ['object_version' => $secondChange['object_version']] + $change],
        false,
        $change['cursor'],
        false,
    ],
    [
        [$firstChange, $secondChange, ['cursor' => $firstChange['cursor']] + $change],
        false,
        $firstChange['cursor'],
        false,
    ],
    [[['cursor' => $resume['cursor']] + $firstChange, $change], false, $change['cursor'], false],
] as [$items, $more, $cursor, $expected]) {
    $page = $fixture['metadata'] + ['items' => $items, 'has_more' => $more, 'next_cursor' => $cursor];
    if (SnapshotValidator::valid('changes', $resume, $page) !== $expected) {
        throw new LogicException('Нарушена проверка порядка публикации или продолжения ленты');
    }
}

$detail = $fixture['metadata'] + $fixture['assessment'];
$check = static fn (array $doc): bool => SnapshotValidator::valid(
    'assessment',
    ['language' => 'ru', 'assessment_id' => 'check_2'],
    $doc
);
if (!$check($detail)
    || !$check($fixture['measured'] + $detail)
    || $check(['risk' => null] + $fixture['measured'] + $detail)
    || $check(['risk_score' => 68] + $fixture['measured'] + $detail)
    || $check(['risk' => $fixture['measured']['risk']] + $detail)
    || $check(array_diff_key($detail, ['risk' => true]))
    || $check(['assessment_id' => 'other'] + $detail)
    || $check(['risk_score' => 0] + $detail)
    || $check(['risk_level' => 'minimal'] + $detail)
    || $check(['data_quality' => null] + $detail)) {
    throw new LogicException('Подмена оценки или маскировка неизвестного риска');
}

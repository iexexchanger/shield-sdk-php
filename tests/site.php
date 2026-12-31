<?php

declare(strict_types=1);

use IEXExchanger\Shield\Modules\Integration\SitePolicy;

require_once __DIR__.'/../vendor/autoload.php';

/**
 * Use one shared set of policy fixtures across both SDKs. Include inconsistent
 * evidence for a signed event to exercise rejection paths.
 */
$roles = json_decode(
    file_get_contents(__DIR__.'/fixtures/sdk/site-roles.json'),
    true,
    flags: JSON_THROW_ON_ERROR,
);

foreach ($roles as $source => $allowed) {
    foreach (array_merge(...array_values($roles)) as $type) {
        $event = ['schema_version' => 1, 'event_source' => $source, 'type' => $type];
        $expected = in_array($type, $allowed, true) ? ['events.'.$source] : [];
        if ($type === 'local.denied' && $expected) {
            $expected[] = 'local.denied';
        }
        if (SitePolicy::scopes($event) !== $expected) {
            throw new LogicException('Расхождение прав источника');
        }
    }
}
if (SitePolicy::scopes(['type' => 'email.sent']) !== []
    || SitePolicy::session(false, '', '', '', 0, 0) !== null
    || SitePolicy::session(true, str_repeat('k', 32), 'alpha', 'server_session_01', 100, 400) !== null
    || SitePolicy::session(true, str_repeat('k', 32), 'alpha', 'server_session_01', 100, 99) !== null
    || SitePolicy::session(true, str_repeat('k', 32), 'alpha', 'server_session_01', 100, 399) !==
        hash_hmac('sha256', implode("\0", ['session-v1', 'alpha', 'server_session_01', '100']), str_repeat('k', 32))) {
    throw new LogicException('Нарушен срок или формат краткой ссылки');
}

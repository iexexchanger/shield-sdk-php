# Shield SDK for PHP

1.1.0 is in development for Shield HTTP contract 1.0. The service validates supplied observations and returns a risk report. Your site owns every business decision.

This branch changes the client API. Existing registry releases use a different request and response format. Use a checkout of this branch for the examples below.

[Installation](docs/installation.md) · [Architecture](docs/architecture.md) · [API](docs/api.md) · [Using reports](docs/workflows.md)

## Analyze an input

Use your private connection URL including its /s/ path and a server-side test credential. This example requires permission to submit a raw email address. Each call is a separate check.

```php
use IEXExchanger\Shield\Shield;

$shield = Shield::connect(apiKey: $apiKey, baseUrl: $baseUrl, environment: 'test');
$report = $shield->checks->screen(email: 'demo@example.org');
$custom = $shield->checks->screen(
    context: [
        'behavior' => ['automated' => true],
        'marks' => ['api'],
        'risk_settings' => ['thresholds' => [5, 15, 25, 35, 45, 55], 'weights' => ['automation' => 47]],
    ],
    label: 'sample',
);
echo json_encode($custom, JSON_THROW_ON_ERROR);
```

The first report inherits the project settings. The second scores 47 points in R5. Labels and marks are optional and have no effect on scoring. Read the full report before applying your own policy.

[MIT](LICENSE) © 2027 iEXExchanger

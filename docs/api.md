# Shield API 1.0.0 · PHP operations

[Connect](../README.md) · [Integration guide](workflows.md) · [Examples](../examples/README.md)

Each call uses POST relative to the private connection URL. The SDK supplies the path and headers.
Use a separate reporting credential. When a row lists several scopes, one applicable scope is required.
Each check returns a risk report. The site decides how to use the findings.

## Checks

| Client call | Route | HTTP | Scope |
| --- | --- | --- | --- |
| `$shield->checks->assess($form, $key)` | `/v1/assess` | 200 | `assess` |
| `$shield->checks->email($emailFeatures, $key)` | `/v1/email/check` | 200 | `email` |
| `$shield->checks->ip($ip, $key)` | `/v1/ip/check` | 200 | `ip` |
| `$shield->checks->batch($items, $key)` | `/v1/assess/batch` | 200 | `assess` |
| `$shield->checks->submitBatch($items, $key)` | `/v1/assess/async` | 202 | `assess` |

## Reports

| Client call | Route | HTTP | Scope |
| --- | --- | --- | --- |
| `$shield->reports->usage($query, $key)` | `/v1/reports/usage` | 200 | `reports:usage` |

Generated from the Shield OpenAPI contract and the interactive SDK examples.

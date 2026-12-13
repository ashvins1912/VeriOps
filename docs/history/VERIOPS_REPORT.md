# VeriOps verification report

## Scope and result

Local Python 3.13 / SQLite demonstration, not an audit of existing GitHub repositories. Existing tests: 4/4 passed. RED: 4 expected failures and 2 controls passed (exit 1). GREEN: 10/10 service tests passed (exit 0). Complete final suite including pipeline checks: 14/14 passed (exit 0). The replay independently executes discovery before RED and then applies the patch, reruns discovery and verifies the full historical suite. The initial manual discovery snapshot was captured after writing the RED tests but before source fixes. CI configuration is included but has not run on GitHub.

## Data flow diagram

```mermaid
flowchart LR
  Client[Client] --> Auth[Trusted upstream authentication adapter]
  subgraph App[Service trust boundary]
    Auth -->|Verified tenant and user| Gateway[Gateway handler]
    Auth -->|Verified principal| Orders[Orders handler]
    Gateway -->|Fixed event name only| Logs[(Log sink)]
    Orders -->|Tenant-qualified lookup| DB[(SQLite orders)]
    Producer[Trusted event producer] -->|Tenant, event ID, SKU, quantity| Consumer[Inventory consumer]
    Consumer --> Tx[Atomic transaction]
    Tx --> Ledger[(Tenant event ledger)]
    Tx --> Stock[(Inventory stock)]
  end
  Repo[Git baseline + trusted recipe] --> Scan[Static discovery]
  Scan --> Red[RED gate]
  Red --> Patch[Source-only patch in worktree]
  Patch --> Green[GREEN gate]
  Green --> Evidence[Verified patch and sanitized evidence]
```

Authentication adapter and producer are conceptual boundaries, not implemented network services. No cache in this demo. Raw health/financial/token fields reach the gateway but are not persisted or logged by the fixed handler. Tenant/user IDs are omitted from audit logs; tenant ID scopes order and inventory DB operations.

## Reproduction and fixes

Run the following reproduction commands on the RED commit (`git worktree add --detach ../veriops-red 9fa91ff` then `cd ../veriops-red`), not on the already fixed main branch. All use synthetic data.

| ID | Severity | Reproduction command | Root cause | Git diff summary |
|---|---|---|---|---|
| V-001 | High | `python -m pytest -q tests/veriops_audit/test_security.py::test_cross_tenant_order` | Lookup uses order ID only; returns another tenant's record | `orders.py`: add tenant predicate and bind verified tenant ID |
| V-002 | High | `python -m pytest -q tests/veriops_audit/test_security.py::test_sensitive_logging` | Logs stringify entire principal and payload, exposing identifiers, tokens, health and financial values | `gateway.py`: replace payload log with fixed message and allowlisted event type |
| V-003 | High | `python -m pytest -q tests/veriops_audit/test_inventory.py::test_duplicate_delivery` | Consumer ignores event ID, so duplicate deliveries decrement stock repeatedly | `inventory.py`: insert tenant-scoped event claim and no-op on duplicate in the same transaction |
| V-004 | High | `python -m pytest -q tests/veriops_audit/test_inventory.py::test_concurrent_duplicate` | Concurrent deliveries both mutate inventory; no unique event claim | Same atomic event ledger fix as V-003; SQLite serializes writes and composite primary key prevents duplicate claims |

V-003 and V-004 share one root cause. Both duplicate tests observed stock 6 rather than 8. The rollback control verifies a failed event can be retried and the tenant control verifies independent event IDs across tenants. Stock decrement already had a conditional nonnegative update in baseline. Three production files changed: 5 insertions, 2 deletions. No tests were modified by the GREEN commit.

## Git evidence

- Baseline: `4a0e4f4`.
- RED: `9fa91ff` (tests only).
- GREEN: `a79cf89` (service source only).
- Replay: `veriops heal --recipe recipes/demo.json --output .veriops/demo`.
- `docs/verification-evidence.json` stores exact test IDs, exits, changed paths and diff statistics.
- `docs/system-map.before.json` lists three static review leads. The post-fix map has none under the implemented rules; this does not prove absence of other vulnerabilities.

## Remaining engineering work

Real multi-service integration, verified authentication and user-level authorization, full data-flow analysis across languages and wrappers, actual queue adapters, broker replay/recovery, conflicting event payload detection, database-specific concurrency tests, test and patch generation, and isolated CI execution with approved tool access are future work. The local worktree is not a sandbox. No live production data or third-party code was examined, no external service was deployed, and public repository publication remains unverified.

# Overall architecture and reliability review

Reviewed baseline: main 7ef76d24303dedbf530ff5d98212a0b66c97f512 (merged P1/P2).
Main CI run 49119860149 succeeded. This is a targeted static engineering review
of core local HTTP/state/registry/verification, provider, contract, frontend
and enterprise boundaries. It is not a complete source-by-source security
audit, external penetration test or measured enterprise capacity study.

## Current and proposed architecture

~~~mermaid
flowchart TD
  UI[React dashboard] --> API[Local HTTP adapter]
  CLI[CLI / MCP] --> Core[Verification and audit services]
  API --> Core
  API --> Registry[Project registry / SQLite WAL]
  Core --> Git[Committed Git blobs / worktree]
  Core --> Policy[Policy / structural analyzers]
  Core --> Sandbox[Scoped Docker candidate sandbox]
  Core --> AI[Approved AI provider]
  Core --> Evidence[JSON / patch evidence]
  Evidence --> Registry
  Enterprise[Separate FastAPI enterprise adapter] --> PG[PostgreSQL queue]
~~~

Target: shared typed service contracts and a consistent revision-bound job
lifecycle, centralized error classification, small status projections,
bounded caches and source inputs, independent resource-limited execution,
authenticated evidence and optional enterprise adapters. Do not collapse
trust boundaries or imply local and enterprise feature parity.

## Findings and remediation

| Priority | Module | Concrete gap | Remediation / status |
|---|---|---|---|
| P0 | server.py detail | A missing patch or absent digest left historical verified status intact; malformed UTF-8 could escape handler | Fixed detail response: bounded exact digest, decoding and redaction checks, fail closed. Persisted historical metadata is not rewritten. |
| P0 | server.py GET/POST/DELETE | Unhandled database/transport exceptions could close connection without JSON; invalid optional AI config broke health | Fixed common exception boundary and health fallback. Expected input vs dependency failures separated for universal audits. |
| P0 | server.py guardrail route | Local mutex did not fence concurrent operations from another API process | Fixed database reservation around diff audit. CLI/direct external mutations remain outside that reservation. |
| P0 | pipeline.py, adapters.py, playwright_adapter.py | Trusted native recipes can execute code on host; detached worktree is not an OS sandbox | Pending: optional dedicated execution broker with deny-by-default network, secrets and filesystem isolation; maintain compatibility for explicitly trusted local execution. |
| P0 | store.py/server.py | PID-only abandoned operation recovery on POSIX; PID reuse and Windows recovery gap; failed final DB commit may leave active state blocked | Pending: fenced leases, heartbeat, bounded recovery and operational error state. Never silently resume untrusted work. |
| P0 | security.py / exports | Pattern redaction cannot guarantee arbitrary PII/PHI or unexpected token formats are absent; legacy evidence remains | Pending: data classification, minimal evidence schemas, retention and independent DLP tests. |
| P1 | projects.py list | Registry loaded entire table once for list and once per item (N+1) | Fixed single transactional registry snapshot; trusted managed heads still require Git checks. |
| P1 | projects.py inventory | Whole-snapshot cache retained one entry per project without global budget | Fixed LRU-like maximum eight snapshots / 16 MiB serialized payload, preserving policy/version keys. Not a total process RSS limit. |
| P1 | server.py busy | Every busy check decoded all historical run payloads | Fixed indexed active-row existence query. Transactional unique active constraint remains. |
| P1 | store.py/progress.py | Progress poll decoded every historical run; grouping rescanned history for every project | Fixed status projection (latest/active, latest scan, count) and linear grouping. Counts still scan matching index entries. |
| P1 | metrics.py | History grouped repeatedly; every verified patch is reopened for integrity | Fixed one-pass grouping. Pending bounded metrics snapshots and pagination, without weakening integrity. |
| P1 | App.jsx/api.js | Frequent idle heavy polling; invalid selected run across project switch; some stale authorization scope retained | Fixed idle 5s vs active 1.8s, hidden 15s, project history validation and scope clearing; read timeout. Pending abortable lifecycle and full cross-request freshness guards. |
| P1 | target_guard.py/load_tester.py | Socket timeout is inactivity timeout, not total deadline; DNS can block; client threadpool may constrain effective VUs | Pending total time budget, DNS isolation, actual active concurrency and explicit measurement completeness. Preserve existing target authorization. |
| P1 | ai_providers.py/model_router.py | Driver-specific configuration added, but operator-supplied endpoints and evaluation summaries still need validation; no live benchmark | Pending endpoint identity and scoped disclosure governance; measured model evaluation and total request deadline. |
| P1 | semantic_index.py/contract_compatibility.py | Python direct-call and lexical Java/TS leads, incomplete advanced schemas and dependency invalidation | Pending compiler-backed graph, native schema tests and held-out defect benchmark. No accuracy percentage claim. |
| P1 | autonomous_healer.py/candidate_ranker.py | Two narrow Python candidates, fixed mutation controls, local process worker bounds | Pending general candidate scope, independent hidden regression tests and evidence-calibrated ranking. |
| P1 | enterprise.py | Queue lease/fencing exists but execution broker, DB RLS, OIDC and resource governance are incomplete | Pending independent multi-tenant isolation validation, backpressure, renewal, secrets and observability. |
| P2 | server.py/App.jsx | Local REST handler and App components are large; validation and state transitions spread across methods | Pending modular services/routes, typed API schemas and frontend query layer. |
| P2 | .github/workflows/ci.yml | Broad existing CI, but no independent capacity/accuracy baseline or production deployment acceptance | Pending held-out multi-stack data, large-history performance and deployment resilience gates. |

## Verification

Use the existing full nine-job CI, new reliability regressions (missing/mismatched
patch, malformed evidence, dependency failure, registry read count, cache limits
and progress projection equivalence), actual Docker verification, frontend
build and E2E. Release only the exact passing head. Do not interpret smaller
query payloads or slower polling as measured end-to-end speedup. The review
does not authorize live mutations, external scanning or automatic deployment.

## Next sequence

1. P0: explicit job lifecycle, crash recovery and execution isolation.
2. P1: bounded history/metrics APIs with cursor paging, per-project jobs and
   full deadline propagation. Preserve existing clients via additive fields.
3. P1: shared compiler and contract engine, independent correctness evaluation,
   safe provider disclosure and calibrated ranking.
4. P2: separate local transport and UI query state, enterprise observability,
   DB tenant boundaries and measured load, resource and recovery tests.

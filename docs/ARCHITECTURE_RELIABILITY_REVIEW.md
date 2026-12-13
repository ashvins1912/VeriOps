# Architecture reliability review — December 2026

Reviewed main 7ef76d24303dedbf530ff5d98212a0b66c97f512. PR 15 is merged;
post-merge workflow 49119860149 has nine successful jobs. Python 3.13 reports
131 passed and 4 skipped (ordinary suite). Green CI establishes tested behavior,
not general detection accuracy, comprehensive security or production readiness.

## Architecture and risk register

| Priority | Observed code evidence | Risk and required treatment |
|---|---|---|
| P0 | pipeline.py, adapters.py, proposals.py: reviewed native tests and generated candidate code run in host worktrees, not hardened OS sandboxes | Trusted local-only mode is not untrusted execution. Introduce separately authorized, immutable image based execution with network disabled by default, restricted mounts, credentials removed and resource/egress policy. Keep native compatibility as explicitly trusted development mode. |
| P0 | projects.py authorize_execution and server.py proposal startup: reviewed revision may change between UI consent, scheduling and actual execution; mutable recipe file is not a reviewed digest | UI consent now resets on project/revision/auth change; expected revision checked when provided. Legacy callers still supported. Next bind execution receipt, recipe digest, patch and test identities to one pinned revision throughout worker lifecycle; fail closed on drift. |
| P0 | server.py universal_request maps any RuntimeError to conflict and all other failures to invalid input; health depends on optional provider | Fixed conflict, timeout and unavailable distinctions for universal audits; health survives invalid AI driver. Remaining endpoints need common typed error envelope, correlation ID, bounded sanitized diagnostics and retry policy. |
| P0 | store.py and server.py persist running state using owner PID; local process death recovery is POSIX-only | Windows and PID reuse, thread-start failure and DB-finalization failure may leave stale runs. Introduce lease heartbeat/fencing, recovery, atomic evidence publish and cancellation. Do not automatically rerun an unknown interrupted mutation. |
| P0 | enterprise.py uses tenant predicates, per-call PostgreSQL connections and a leased read-only scan queue; local and enterprise APIs differ | Existing tenant predicates and lease fencing are positive. Add RLS, credential lifecycle/SSO, independent tenant isolation tests, pool budgets and feature compatibility matrix before internet-facing deployment. |
| P0 | discovery.py, server.py, enterprise.py and CLI persist structured evidence; redact_data handles recognized patterns, not all sensitive fields | Apply existing redaction at identified scan write boundaries (implemented here). Full arbitrary PII/PHI protection requires data classification, separate sensitive evidence access, retention, encryption and independent DLP checks. |
| P1 | App.jsx polls projects, policy catalog, run history, map and selected detail every 1.8s, plus status every 2s; store.runs decodes all rows | This branch uses indexed existence check and compact progress projection, and separates connection from action errors. Remaining UI polling needs revision-keyed lightweight status, conditional fetch, adaptive intervals, aborts, pagination and explicit stale-state handling. |
| P1 | inventory(), tracked(), semantic_index.py, report_exporter.py and provenance.py separately read and parse sources | P0 batches Git reads and reuses file-local policy results; later analyzers still repeat reads. Introduce shared immutable AnalysisContext with revision, blob IDs, parser/rule versions and explicit coverage. Bound total cache payload and count. Compare full vs incremental result equality on changed dependencies. |
| P1 | semantic_index.py bounded Python direct calls, Java/TS lexical names; integration_audit.py literal URL matching; contract_compatibility.py direct OpenAPI and explicit declarations | Improve precision through compiler adapters, qualified names, import resolution, control/data-flow, framework route prefixes and native schema resolution. Distinguish review leads from runtime-confirmed defects. |
| P1 | candidate_ranker.py and mutation_checks.py use equal scoped evidence, line count and fixed controls | No general repair correctness score. Add independently labeled historical bugs, hidden behavior tests, mutation controls, measured compatibility and performance; never rank a failed mandatory gate. |
| P1 | ai_providers.py, model_router.py, proposals.py | Separate driver config is implemented; model routing is offline recommendation, not calibrated live task selection. Pin approved endpoint/model/disclosure policy, bounded retries and timeouts; source disclosure must be explicit. |
| P1 | git_connector.py switch and sync update files and SQLite in separate steps | Recovery journal needed for partial checkout/metadata failures, preservation of previous checkout, reviewed clean-state checks and manual recovery instructions. |
| P2 | server.py synchronous universal audits and globally serialized mutation namespace; verification_scheduler.py local semaphore | Long operations lack persisted lifecycle and cancellation. Move to durable jobs, fair resource-aware scheduling and bounded independent workers, reuse existing enterprise lease fencing only after isolation testing. |
| P2 | performance_profile.py measures only process wall/CPU and cache bytes on a single revision | Measure cold/warm/incremental p50/p95, RSS, child CPU, request concurrency, DB size and long-run retention; do not claim speedup from subprocess count alone. |

## Implemented in this reliability increment

- Optional AI driver failure no longer makes local static health unavailable.
- A repository progress SQL projection returns at most two decoded runs per
  project (latest/active and latest scan) with exact counts; busy check uses
  indexed existence rather than deserializing history. SQL still scans history
  for counts/window ordering, so this is a decode/transfer optimization, not a
  measured end-to-end speedup. Historical integrity checks remain separate.
- Revision confirmation is cleared on repository, revision or authentication
  switch. The UI sends the reviewed head; the backend refuses mismatches if
  supplied. Legacy clients without this field remain supported.
- Universal audit input, operation conflict, timeout and internal failure return
  distinct 400/409/504/503 responses; reservations are released on audit failure.
- Native pytest and supported executable runners use owned process-tree cleanup
  on success/failure/timeout. Windows Maven/Gradle batch wrappers and npm
  dependency install still require dedicated launcher integration.
- Recognizable-secret redaction at identified scan output boundaries. Not full
  DLP or source sanitization.
- Separate connection errors from action errors; successful polling does not
  erase unrelated action errors.

## Acceptance sequence

1. Exact-head CI: existing Python matrix, native adapters, frontend/E2E,
   enterprise, Docker isolated repair, macOS and Windows process-tree checks.
2. Reproduce startup with invalid AI config, stale consent mismatch, internal
   audit failure with released reservation, and compact status equivalence.
3. Independently validate execution isolation and revision/recipe receipt
   binding, lease recovery, typed diagnostics and tenant storage before making
   production readiness claims.
4. Add baseline measurements on representative Java Spring Boot/Kafka,
   React/TypeScript, Python, SQL and AI repositories. Track per-rule precision,
   recall and abstention, candidate top-1 and mutation score, latency and RSS.
5. Introduce shared analysis context, incrementality and UI/API polling
   improvements only with full-scan equivalence and performance evidence.

This review is source inspection and focused engineering changes, not an
independent penetration test or whole-application benchmark. No merge without
successful exact-head CI.

## Reliability continuation — consolidated with PR 16

The branch incorporates the already merged PR 16 bounded progress projection,
metadata dispatch, and evidence read protections. Additional improvements:

- Unified report analysis uses one pinned commit and a request-local Git
  tree/blob cache (maximum 1500 blobs / 20 MiB of payload, 4 MiB cached tree).
  Selection budgets remain per analyzer. No source is persisted or shared
  across requests. Provenance uses batch reads without changing leaf ordering.
  Work counters distinguish actual tree reads and blob reuse; AST parsing
  remains independent and no wall-clock speedup is claimed.
- Managed reviewed recipes are bound to exact recipe and patch SHA-256 values at
  registration. Existing managed recipes without a binding must be registered
  again. Native CLI-trusted recipes retain their existing behavior. Proposal
  execution checks the selected revision before reading or disclosing source.
  This is not a sandbox or an externally signed approval.
- Local recovery is transactional and uses cross-platform process-owner checks.
  Linux/Windows creation identity and macOS start-time evidence help distinguish
  PID reuse; uncertain probes retain the reservation. Interrupted runs are
  marked blocked, never replayed. Worker-start failure is persisted. No lease
  expiry takeover or distributed heartbeat is implemented: a live but wedged
  owner is deliberately not reclaimed. External child cleanup after a process
  crash still requires inspection.
- Existing independent CI jobs are mandatory on the reconciled exact head.
  Full isolation, durable distributed scheduling, RLS and independent benchmarks
  remain outstanding.

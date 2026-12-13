# P0/P1/P2 hardening acceptance boundaries

P0: JVM reports are removed from reviewed worktree/test fixtures before each
native run; missing fresh reports fail closed, never inferred as RED. CI
prepares dependencies on a fixed synthetic fixture, with bounded retries
only before test execution. This does not prove the earlier Maven failure
was a network error (the previous log omitted tool output).

P1: candidate records are bounded and scope-validated; conflicting gate,
mutation or size evidence for an identical patch disqualifies every copy.
Ranking remains a scoped evidence ordering, not a probability of correctness.

P2: PostgreSQL scan admission adds cluster-wide active lease limits
(VERIOPS_CLUSTER_ACTIVE_SCANS, default 32, 1–256) and per-tenant pending
queue limits (VERIOPS_TENANT_PENDING_SCANS, default 200, 1–10000).
Use identical limits across API/worker replicas. A short advisory transaction
lock serializes claims; tenant enqueue uses a separate tenant-scoped lock
and returns existing idempotent requests even when full. These are lease
and queue limits, not distributed CPU/memory quotas; expired workers may
still be running and distributed candidate execution remains out of scope.
No production configuration, migrations or external workloads are run.

P1 compiler import indexing: actual javac and TypeScript syntax adapters now
emit unambiguous explicit Java type imports and relative TS/JS imports.
Impact analysis unions their old/new graphs. Unsupported wildcard, static,
dynamic, package aliases and ambiguous resolutions are not certified; full
regression remains mandatory. With --index-cache and an operator-pinned
VERIOPS_COMPILER_TOOLCHAIN_ID (64 lowercase hex characters), unchanged
per-file syntax records are reused from a bounded private SQLite cache
(512 rows, 64 KiB each). Source hash, file suffix, repository scope,
parser and executable content plus the supplied toolchain identity key
each entry. No raw source is cached. This is syntax reuse, not a complete
incremental type checker; toolchain dependency changes must rotate the
operator identity. Only successful parse records are persisted.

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

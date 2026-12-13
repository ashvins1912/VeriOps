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

P2 durable candidate execution: opt-in PostgreSQL queue jobs of kind
candidate use existing lease, heartbeat, cancellation and retry fencing.
Only a local administrator can approve an exact registered revision and
immutable Docker image using the enterprise candidate-approve CLI; API
operators can request only approved revisions. Workers check approval
before execution and again transactionally before publication. A revoked
approval discards the result. No raw patch is returned by the API. A
separate cluster candidate active-lease cap (default 2, range 1–16) is
enforced alongside the total and per-tenant caps. The existing narrow
zero-test fixed Python harness runs in offline Docker worktrees, never
automatically applies a patch. Configure VERIOPS_ENABLE_DISTRIBUTED_CANDIDATES=1
and the same VERIOPS_HEAL_SANDBOX_IMAGE on API and worker replicas; only
worker hosts need Docker access. Apply additive schema init and rerun
init-rls before coordinated rollout. Revocation does not preempt a running
container; it fences publication. Candidate QA mocks the approved harness
at the durable queue boundary; existing Docker CI separately tests the
actual scoped harness. General multi-language distributed repair and
production workload/capacity validation remain outside this scope.

P0 approval epochs: each administrator approval creates a new random epoch.
Queued and leased candidate jobs bind that epoch. Revocation followed by
reapproval cannot resurrect earlier jobs; a new idempotency key is needed.
The API never exposes the epoch. Redaction recognizes normalized structured
sensitive field aliases, credential-bearing database URIs, common compact JWTs
and explicitly labeled SSN/Aadhaar text. This is bounded pattern-based
redaction, not arbitrary PII detection, encryption or compliance certification.

P0 durable local read-only scan queue: `veriops --registry PATH local-scan-queue enqueue
--project ID --revision SHA --request-key KEY`, then `local-scan-queue
work-once` with the same registry, and status/cancel with --job ID.
SQLite persists pending scans, idempotency keys, lease tokens and attempt
counts; a worker must acquire the existing exclusive local operation lock.
Expired leases are replayed only after confirmed process-owner exit,
and only for committed-source scans. Running cancellation fences publication,
not preemptive process termination. The queue is opt-in CLI only, does not
replace existing dashboard job execution, and never queues healing mutations.
Backup verification includes its stored payloads. No production data changed.

P1 candidate ranking acceptance: `veriops candidate-benchmark --dataset
/private/tournaments.json --acceptance /private/policy.json`. Each tournament
contains candidate records and acceptable_patch_sha256 labels, independently
determined using hidden behavior tests. Empty labels indicate no valid
candidate. The report measures top-1 correctness (abstentions count as
misses), safe rejection of negative tournaments, and 95% Wilson lower
bounds. Policy requires a frozen dataset SHA-256, positive and negative
sample minima and both lower-bound thresholds. No raw candidates are
exported. The command validates ranking behavior on supplied evidence;
it does not independently execute hidden tests or calibrate per-patch
probabilities. External corpus and labels remain required.

P1 optional source-only semantic checks: VERIOPS_COMPILER_SEMANTICS=1
with the existing reviewed compiler configuration checks up to 128 selected
files and 2 MiB per language. JavacTask.analyze disables annotation processing
and external class/source paths; the TypeScript compiler uses a restricted
host with selected sources and trusted standard library declarations only.
Compiler errors prevent publication of resolved-call evidence. No project
build/config, external dependencies, emitted code or raw diagnostics are
executed/exported. This is deliberately not a complete project type checker
or inter-language dataflow analysis; missing dependencies produce partial
coverage. Whole-program checks are recomputed even when per-file syntax
records are cached. CI also caches Maven fixture dependencies and cancels
superseded non-main workflows; real verification gates remain mandatory.

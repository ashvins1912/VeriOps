# Production foundation: architecture acceptance and remaining boundaries

Base: merged PR 17, commit 7c00e92db6e300dbc4aa66a39613cb894993b2c7.
The earlier release passed all nine jobs on both push and PR workflows.
This increment adds the next set of implementation controls. No production
deployment, live third-party test or independent certification is implied.

| Priority | New implementation | Remaining acceptance boundary |
|---|---|---|
| P0 isolation | Explicit offline Docker mode for pytest and dependency-free Node, bounded committed/worktree snapshot, no network, non-root, immutable local image, limited writable evidence file, resource bounds, fail closed | Maven/Gradle/Playwright offline dependencies and isolation, adversarial evidence validation, VM/microVM isolation, host Git toolchain and worktree safety, externally reviewed security |
| P0 job lifecycle | Existing PostgreSQL lease fencing plus heartbeat, queued cancellation, tenant-scoped active lease budget; PR17 local process identity recovery | Local durable leases/heartbeats, cancellation of running jobs, persistent job orchestration for all audits, hard resource scheduling and crash reconciliation |
| P0 sensitive data | Explicit structured sensitive-field redaction plus existing secret patterns, no raw source exported in evaluation | Arbitrary PII/PHI in free text or source, historical data cleanup, encryption/retention and independent DLP; no compliance certification |
| P0 tenant RLS | Opt-in dedicated tenant database login and restrictive policy for project/run/event access, row_security_active check | Privileged provisioning/authentication/webhook/worker plane remains distinct only in code, not fully separate services; OIDC, credential lifecycle, production role and isolation review |
| P1 shared AST | Bounded read-only Python AST reuse inside existing revision-bound analysis scope | Whole-program semantic graph, Java/TS compiler adapters, dependency-aware persistent parse index |
| P1 dashboard | Existing adaptive polling plus cursor-based run history pages and scoped older-page requests | Full UI conditional fetch and stale-state design, real large-history usability tests |
| P1 accuracy | Local operator-labeled benchmark intake with explicit abstentions, no source export | Independently curated real-world holdout corpus, per-language coverage calibration, hidden candidate behavioral tests, general mutation testing and accuracy targets |
| P2 observability | Fixed-cardinality Prometheus HTTP counters/histograms and request IDs in local/enterprise modes | OpenTelemetry spans and exporters, queue/candidate/resource metrics, Grafana deployment, distributed aggregation and alerts |
| P2 distributed workers | Existing PostgreSQL read-only scan queue with fenced renewal, per-tenant active budget and queued cancellation | Distributed isolated test/candidate workers, weighted resource budgets, fault tolerance and enterprise feature parity |
| P2 performance | 1,000-file synthetic CI scale fixture, cold/warm/incremental timings, full-scan equality, lifetime RSS where supported | Real repositories, concurrency/load, long-running memory and storage retention, capacity targets |

## Configuration and operational safety

For offline native test execution, build the existing local image on a trusted
host and set VERIOPS_EXECUTION_MODE=docker and VERIOPS_TEST_SANDBOX_IMAGE to its
local image ID. No implicit pulls, arbitrary commands, or Docker socket inside
the dashboard container. Offline mode refuses unsupported adapters and missing
dependencies rather than reverting to native execution. The snapshot intentionally
excludes .git metadata, untracked files and symlinks; tests requiring these or
network access may fail closed. The user must review the image and recipe.
Native mode remains the default for backward compatibility; it executes trusted
code and is NOT a sandbox. JUnit evidence is produced by the reviewed test
suite, not an adversarially independent attestation.

For RLS, initialize the existing enterprise schema using the admin DSN,
provision a dedicated non-owner, non-superuser, non-BYPASSRLS login externally,
then use the enterprise init-rls --role command and configure
VERIOPS_TENANT_DATABASE_URL for tenant-facing operations. The admin DSN is
still required for authentication and read-only scan workers. The tenant role
must not be exposed to end users: the trusted API sets a transaction-local
tenant context. RLS protects against missing tenant predicates, not compromise
of the trusted API or privileged role. Use an isolated QA database first;
review existing policies/grants and back up before changing production roles.
Only queued scans may be cancelled; interrupted read-only scans can be retried
by the pre-existing lease budget. Never automatically replay unknown mutations.
Set the same VERIOPS_TENANT_ACTIVE_SCANS value (default 2; range 1–8) in every
worker. This caps active leases, not CPU or memory across a cluster.

Authenticated local /api/telemetry and enterprise /v1/telemetry expose
Prometheus text metrics; no source paths, request bodies, tenant labels or
secrets are included. Counters reset per process restart. These endpoints expose
aggregate operational information; restrict scraper access and do not publish
them on the internet. No OpenTelemetry collector or Grafana service is required
for local startup.

## Evaluation

veriops benchmark --dataset cases.json --output result.json

The JSON dataset is a list of objects with language (py/js/ts/java/sql), source,
rule_id and expected (boolean). Keep source in a protected local file; report
uses hashes and labels rather than raw source. Do not include real credentials,
PII or PHI. Invalid syntax and explicitly unsupported cases abstain; report
metrics are conditional on evaluated cases and target-rule presence. The
operator must independently establish accurate labels and supported rule/language
scope. No candidate accuracy estimate is generated.

veriops scale-profile --files 1000 --output scale.json

The synthetic fixture lives in a temporary Git repo and does not mutate a
registered repository. The profile compares actual cold/warm/incremental
observations and full result equality. Peak RSS is process-lifetime high-water
and may include earlier work. No real-world throughput claim is made.

Merge only after all required jobs for the exact final candidate pass. Keep
legacy native commands, local zero-configuration startup and enterprise QA
profile operational. Review and test outstanding production boundaries before
advertising universal accuracy or fully isolated autonomous execution.

## Release acceptance and running scan cancellation

The new aggregate release-acceptance CI job fails on failed, skipped or
cancelled required jobs. Each Python backend job checks authored smoke
accuracy and synthetic incremental/full-scan equivalence against explicit
evidence gates; this is not an independent real-world benchmark. Configure
repository branch rules to require release-acceptance and pull requests,
including for administrators. The workflow itself does not set branch rules.

Apply the additive enterprise schema migration with the existing init command
before deploying the new worker/API, and rerun init-rls for configured tenant
roles. A running read-only scan cancellation marks cancel_requested while
retaining the worker lease and active quota. Completion discards its result;
expired cancelled leases become blocked rather than being retried. A running
status with cancel_requested=true means cancellation is pending, not that the
worker was killed. This is result fencing, not preemptive process cancellation.
Deploy workers and API together after migration; older workers do not enforce
the new cancellation field. No production database has been changed here.

## Authorized QA deadline and measurement hardening

The fixed-origin HTTP QA transport now bounds DNS waiting to three seconds,
with at most four outstanding resolver calls; a stalled native resolver can
retain its slot until the OS returns. Numeric socket addresses remain pinned.
HTTP requests use a three-second total transport deadline with socket shutdown
for trickling responses, including TLS and body reads. Load tests use a dedicated
bounded executor, report observed peak client request concurrency and issuance
completeness, and cannot pass the SLA if the request cap truncates measurement.
The configured duration bounds issuance, not DNS or final request drain.
Local synthetic regressions cover deadlines; no external target was contacted.
These controls do not establish production throughput or network-wide deadlines.

## Optional compiler-backed syntax indexing

Set VERIOPS_JAVA_PARSER=1 with a trusted JDK 17+ on PATH and/or set
VERIOPS_TYPESCRIPT_MODULE to the absolute typescript.js path in a trusted
operator-installed TypeScript package outside the analyzed repository.
The semantic index now reports a separate compiler_index section with
compiler-derived declarations and parse diagnostics, explicit disabled,
unavailable and partial coverage, and bounded committed-source input. No
project configuration, annotation processors, plugins, build or package install
is executed by the parser. Java uses JavacTask.parse and TypeScript uses
createSourceFile; neither performs whole-program binding or type checking.
The trusted toolchain runs locally on synthetic temporary source files; this
is not a hostile-code isolation boundary. Dependency resolution remains the
existing conservative Python graph; compiler syntax output does not relax
full regression requirements. The native CI job exercises both actual parsers.

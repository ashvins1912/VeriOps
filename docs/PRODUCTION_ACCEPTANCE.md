# Production acceptance

CI success is necessary but not production certification. Record the exact deployed image digest, commit, environment, date, owner and evidence for each gate. Missing evidence blocks certification.

| Gate | Required evidence |
|---|---|
| Governance | Main ruleset requires release-acceptance, reviewed PRs, no force pushes or bypass except audited emergency process. Verify settings independently. |
| Dependency resilience | Cold and warm JVM fixture builds; cache reuse; simulated HTTP 429 recovery; offline Maven/Gradle adapter verification. Cache is an optimization, never a substitute for verification. |
| Supply chain | Reviewed dependency locks/checksums, pinned image digests, SBOM, vulnerability and secret scans; no unaccepted critical/high findings. |
| Security | Independent threat model and authorization, tenant isolation, sandbox escape, SSRF, injection and secret-redaction tests in isolated QA. |
| Accuracy | Representative labeled production-like corpus, precision/recall and false-positive rates by language, compared with approved baseline. |
| Capacity | Approved workload and SLOs, p95/p99 latency, throughput, memory and queue saturation under sustained and peak load. |
| Recovery | Restore encrypted backups in isolated QA; measure RPO/RTO, validate integrity and rehearse rollback. |
| Operations | Alert delivery, incident ownership, runbooks, audit retention, canary and rollback evidence. |

## Release procedure

1. Run all existing CI gates on candidate and merged SHA; no missing, failed or cancelled jobs.
2. Collect the above evidence in an isolated production-like environment; never use live customer data or mutate production during tests.
3. Obtain owner approval of SLOs, RPO/RTO and residual risk before certification.
4. Deploy only under separate authorization, with immutable image digest and rollback plan.

## JVM dependency recovery

The reviewed fixture uses BuildKit layer caching scoped to the JVM fixture. The complete dependency layer includes Maven and Gradle caches inside the image, preserving offline execution. Cache misses still require upstream availability. Bounded exponential backoff with jitter applies to dependency preparation only; failed adapter verification is never retried to mask failures. A trusted artifact proxy requires separately provisioned infrastructure and approved credentials; do not use an unreviewed public mirror. Verify cache reuse and offline execution in CI before accepting this change.

## Architecture acceptance continuation

This change extends the existing revision-scoped AnalysisContext, incremental policy cache, evidence-first candidate ranker, holdout gates, queue leases, tenant controls and telemetry. It does not replace them or authorize live execution.

| Priority | Implementation / evidence | Exit criteria |
|---|---|---|
| P0 release | CI PR event types, credential cleanup, bounded jobs | Exact-head push + PR 10/10 each, actual main ruleset, post-merge main CI |
| P0 dependency | Main-only manual fixture preparation; approved registry digest and committed-input binding; existing offline tests | Trusted package access, approved immutable digest, cold/warm and rate-limit failure drills, approved upstream proxy |
| P0 supply chain | Read-only candidate workflow except manual package preparation; approved fixture digest | Resolve reviewed Python/npm/transitive locks, pin actions/base images, verify SBOM, scans and signed provenance |
| P0 isolation | Existing non-root/offline verification retained; no new live execution | Independent sandbox and tenant isolation assessment, egress denial and resource limit tests |
| P1 context | Validate committed blob batch cardinality, identity, size, content digest and root before caching | Existing scale-profile equivalence gate and new integrity tests; realistic workload profiling |
| P1 ranking | Deterministic patch ranking with first-submitted duplicate representative retained; top-five hit rate, MRR, NDCG@5 with abstentions included | Independently labeled frozen tournaments, representative holdout and reviewed thresholds; no unverified candidate promoted |
| P1 performance | Existing bounded synthetic scale-profile and incremental work counters | Representative repository latency, RSS, throughput and concurrency measurements against approved baseline |
| P2 enterprise | Existing queue leases, PostgreSQL, tenant authorization and telemetry are retained | Production-like load, worker failover, restore and rollback, alert delivery and owner-approved SLOs/RPO/RTO |

### Immutable fixture operation (QA only)

After review and merge of the preparation workflow, an authorized maintainer may manually dispatch **Prepare reviewed JVM fixture** on main. The job builds the image, runs the existing offline Maven/Gradle adapter acceptance, then publishes the QA fixture and uploads its immutable digest reference. It does not deploy VeriOps. The image binds its label to the committed JVM Dockerfile and fixture tree. Review provenance, upstream dependency locks, base images, vulnerability results and package access before approving a digest. Set repository variable VERIOPS_JVM_FIXTURE_DIGEST to the approved sha256 digest only after that review. CI refuses an invalid digest, unavailable image or mismatched fixture inputs; it does not silently fall back to a mutable tag. If no digest is configured, the existing cached build remains in use and cold builds still require upstream access. Do not send proxy credentials to untrusted PRs. Provisioning GHCR access, a trusted proxy, signing/scanning and branch protection is a separate authorized operation.

### Evidence bundle integrity

Collect distinct actual gate artifacts in an isolated review directory. The manifest.json file must have the exact candidate revision and a gates object with keys ci, governance, dependency_resilience, supply_chain, security, accuracy, performance, capacity, recovery, operations. Each entry must contain status (passed only with verified evidence), reviewer, relative artifact and SHA-256 of artifact bytes. Do not commit secrets, customer source or raw production evidence. Run:

    python scripts/architecture_acceptance.py /path/to/review-bundle --revision FULL_COMMIT_SHA

The validator rejects missing, stale, malformed, duplicate-path, traversing or tampered evidence. Its successful result is **structural integrity only**, not independent assurance, signed attestation or approval to deploy. Reviewers must validate actual evidence contents and signatures/identity separately. A generated manifest cannot certify itself. No maturity score should be promoted to 10/10 without all ten independently reviewed gates, exact-SHA CI, and operational evidence.

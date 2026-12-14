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

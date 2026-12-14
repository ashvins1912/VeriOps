# Production acceptance: independent review gate

The release CI verifies engineering regressions, not production certification.
This additional opt-in offline command verifies a set of externally signed,
revision-, image-, and environment-bound acceptance reviews.

Install the test or enterprise extra (cryptography is required). Keep all
evidence and the trusted reviewer policy outside the audited repository, in a
private operator-controlled directory. Freeze the policy SHA-256 out of band.
Use `python -m veriops.production_acceptance --bundle /private/evidence
--policy /private/reviewers.json --policy-sha256 POLICY_DIGEST --revision
COMMIT_SHA --image-sha256 IMAGE_DIGEST --environment APPROVED_ENVIRONMENT`.
It exits nonzero unless every gate is accepted. It performs no external tests,
deployments, key generation, signing, or production actions.

Reviewer policy: version 1, max_age_days (1–30), reviewers array of {id, role,
public_key_hex} for Ed25519 public keys (64 lowercase hex characters).
Distinct keys and identifiers for governance, security, accuracy, and operations.
The operator must establish real organizational independence and protect
private signing keys. The policy itself is not generated from the repository.

Evidence bundle: reviews.json with {version:1,reviews:[{statement,signature}]}.
Each statement has gate, reviewer, revision, image_sha256, environment,
artifact_sha256, issued_at, expires_at (UTC YYYY-MM-DDTHH:MM:SSZ), passed
(boolean true). Sign the exact canonical JSON (sorted keys, comma/colon
separators, ASCII escaped, no trailing newline), base64-encode the Ed25519
signature, and supply a corresponding GATE.json artifact. Artifacts are
bounded to 16 MiB; no artifact bodies are printed.

| Gate | Review evidence required |
|---|---|
| exact_ci | Normalized push, pull_request, main CI export with revision (release SHA), candidate_sha and source_tree. Each event object contains sha, tree, run_ids and jobs mapping. Both pre-merge candidate workflows must be green at the exact candidate SHA; post-merge main CI must be green at the release SHA and the Git trees must be identical. Every required job must succeed, including postgres-recovery-qa. |
| branch_protection | Normalized signed rule review: branch=main, require_pull_request, strict_up_to_date, admin_bypass_disabled, force_push_disabled, deletion_disabled all true, and required_checks containing release-acceptance and postgres-recovery-qa. Administrators configure this externally. |
| sandbox_security | Independent escape/threat-model review, approved immutable images, offline execution, isolation level appropriate to risk. |
| data_protection | Encryption at rest/in transit, retention, credential rotation, DLP review. |
| identity_integration | Approved IdP integration, issuer/key rotation, tenant separation and revocation tests. |
| semantic_analysis | Dependency-aware full-project compiler/dataflow accuracy review including explicit unsupported cases. |
| detector_holdout | Actual independent detector holdout acceptance report with passing gates and frozen dataset digest. |
| candidate_holdout | Actual independent candidate tournament acceptance report with passing gates and frozen dataset digest. |
| capacity | Approved load profile, throughput, latency, resource and error-rate SLOs, raw evidence under reviewer custody. |
| availability | Authorized multi-replica failure/lease/recovery exercise. |
| disaster_recovery | Isolated PostgreSQL/artifact/credential recovery, independent backup verification, measured RPO and RTO. |
| observability | Collector, Grafana and alert delivery, privacy, retention and incident response review. |

No signed review is supplied by this repository. Unit tests generate fictional
keys and evidence in temporary directories only. A signature verifies a trusted
reviewer's assertion, not the actual truth of an external claim. The verifier
checks the artifact digest and selected machine-readable CI/holdout fields;
the remaining artifacts require reviewer judgment. Do not self-sign or use
synthetic data to certify a production deployment. No numeric maturity score
is produced. The normal engineering release gate remains mandatory.

The synthetic PostgreSQL recovery QA job is now part of the aggregate
release-acceptance workflow, so a failed, missing or skipped recovery job
blocks engineering acceptance. It uses two disposable containers with
`--network none`, no published ports and no host repository mounts.

## Dependency resilience and operational evidence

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

The signed independent review gate above remains authoritative; the operational checklist supplements it. All eleven engineering jobs, including PostgreSQL recovery, must pass on each required workflow.

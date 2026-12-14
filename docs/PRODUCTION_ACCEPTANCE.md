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
The CLI defaults to `--minimum-policy-version 4` and exits nonzero unless every gate is accepted under at least that policy version. Versions 1–3 are historical compatibility formats; explicitly lowering the minimum is for legacy evidence inspection only, not 9.5+ acceptance. The Python `verify()` API retains its historical compatibility default; production callers must explicitly pass `minimum_policy_version=4`. It performs no external tests,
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

## Architecture acceptance continuation

This change extends the existing revision-scoped AnalysisContext, incremental policy cache, evidence-first candidate ranker, holdout gates, queue leases, tenant controls and telemetry. It does not replace them or authorize live execution.

| Priority | Implementation / evidence | Exit criteria |
|---|---|---|
| P0 release | CI PR event types, credential cleanup, bounded jobs | Exact-head push + PR 11/11 each, actual main ruleset, post-merge main CI |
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

The validator rejects missing, stale, malformed, duplicate-path, traversing or tampered evidence. Its successful result is **structural integrity only**, not independent assurance, signed attestation or approval to deploy. Reviewers must validate actual evidence contents and signatures/identity separately. A generated manifest cannot certify itself. No maturity score should be promoted to 10/10 without all twelve independently reviewed signed gates, exact-SHA CI, and operational evidence.

The structural evidence-bundle check is supplementary, not a substitute for the independent signed twelve-gate verifier. Each required CI workflow must pass all eleven engineering jobs including PostgreSQL recovery.

## Final consolidation and remaining acceptance

This candidate incorporates the PR #27 tree into a branch from main. The eleven engineering gates remain mandatory, including PostgreSQL recovery. The source policy check rejects mutable action references and persisted checkout credentials. It does not attest that pinned code is safe. Upstream action tag resolutions were checked before pinning. Frontend CycloneDX SBOM and Python installed-package inventory are CI evidence, not transitive locks or vulnerability clearance. The fixture-release environment must be configured with independent reviewer approval and main-only deployment restrictions before dispatching fixture publication.

### Administrative governance (requires repository administrator)

Configure an active main ruleset with pull request review (at least one independent approver, stale approval dismissal and latest push approval), strict up-to-date required status checks for release-acceptance and postgres-recovery-qa, no force pushes, no deletion, no routine bypass. Verify the effective rules using repository settings, not merely this document. Do not change settings from a CI token. Require environment approval for fixture-release. Existing evidence gates must not be weakened to force green CI.

### Remaining measurable exit criteria

- Supply chain: generate and review actual platform-compatible Python and npm locks from approved registries, require frozen installs, verify container base digests, scan the resolved dependency and image SBOMs and record signed provenance. An unreachable registry is a blocker, not grounds for invented locks.
- Context: concurrent cache budget accounting, unscoped Git object digest verification and graph invalidation on source pipeline changes are covered by implementation and regression tests. Real workload latency, memory and dependency-aware incremental graph equivalence still require measurement.
- Ranking: independent frozen detector/candidate holdouts and operator-approved statistical thresholds; do not infer calibration from synthetic tests. Preserve abstention and negative controls.
- Enterprise: run isolated tenant boundary, identity, sandbox, worker failure, backup restore and peak-load drills; collect telemetry, alert delivery and owner-approved SLO/RPO/RTO evidence. Synthetic PostgreSQL restore is not production disaster recovery.
- Acceptance: obtain actual independent signed reviews for the twelve authoritative gates, exact candidate and merged tree CI, and an approved immutable release image. No self-certification, deployment or numeric maturity promotion solely for source changes.

## Measured acceptance continuation

Node, Python, Gradle, Maven and PostgreSQL base references are pinned to digests observed in successful CI jobs [Docker](https://github.com/ashvins1912/VeriOps/actions/runs/49223290300/job/151429648405) and [recovery](https://github.com/ashvins1912/VeriOps/actions/runs/49223290300/job/151429648281). This records reproducible image identities, not image signing, vulnerability clearance or proof of every supported architecture. Revalidate platform support and scan approved images before release. The source-policy gate rejects mutable external Dockerfile bases, Compose database images and Actions service images, and rejects unapproved job permission escalation. Fixture publishing remains manually gated on main; administrators must actually configure the environment approval policy.

CI now exports the actual resolved frontend package-lock.json, CycloneDX SBOM and their SHA-256 checksums, and Python resolved versions plus pip dependency consistency checks. npm ci is used when a lock exists. These artifacts are review candidates, not approved committed transitive locks; review and commit an actual generated lock, verify Python wheel hashes per supported environment, then require locked installs. Registry resolution was unavailable in the implementation environment, so no synthetic lock or vulnerability clearance is asserted.

For a representative authorized committed repository, run:
```sh
veriops performance-profile --root /approved/repository --iterations 5 --output /private/profile.json
veriops performance-acceptance --report /private/profile.json --policy /private/performance-policy.json --policy-sha256 APPROVED_POLICY_SHA256
```

The policy has revision, platform, min_files, min_warm_samples (2–4), max_cold_ms, max_warm_p95_ms, max_peak_rss_bytes and max_cache_bytes. Freeze the policy digest independently. The command recomputes warm p95 from observations, checks complete scan coverage, and refuses unknown RSS or insufficient samples. RSS is process-lifetime high-water, not per-scan memory; this is an observed local workload acceptance gate, not independently authenticated capacity evidence or a production SLO. A representative frozen workload and operator-reviewed thresholds are required.

Retain all eleven engineering jobs per exact-SHA push, PR and merged main. Independent governance, security, identity, semantic and candidate accuracy, capacity, availability, disaster recovery and observability evidence is still mandatory for the signed twelve-gate verifier. Do not report a production maturity score above 9 solely from these source changes.

## Evidence-backed roadmap continuation

The exact candidate 7cf3d4cf3238150cc2a531c2b4966fe8fa1e3b9f passed all eleven jobs in both [push](https://github.com/ashvins1912/VeriOps/actions/runs/49227949845) and [PR](https://github.com/ashvins1912/VeriOps/actions/runs/49227955586) workflows. The downloaded artifact archives matched their GitHub-reported SHA-256 values. All three Python resolved-version inventories were identical; constraints/ci-linux-test.txt records those observed versions and is enforced for the Linux backend matrix. This is not a wheel-hash lock and does not constrain all runtime extras or other platforms.

The actual frontend lock from artifact 16723377664 has SHA-256 9645b3c8cb6f65cd4e4eb6d9f6323d84759fdaf93e77f6d88b9f849b8f8efb82, with 118 dependency entries. Review that exact lock and commit it at frontend/package-lock.json; an uncommitted artifact is not a durable dependency lock.

Observed Linux x86_64 repository profile on the accepted candidate, 180 files scanned, zero skipped:
| Python | Cold ms | Warm p95 ms (2 samples) | Process peak RSS bytes |
|---|---:|---:|---:|
| 3.11 | 1645.266 | 757.115 | 55750656 |
| 3.12 | 1882.853 | 749.543 | 57143296 |
| 3.13 | 1879.278 | 753.327 | 56913920 |

All three 1,000-file synthetic fixtures matched full scans, with 999 reused file-local policy results and one re-evaluated after a change. These are actual CI observations, not independent real workload or production capacity guarantees.

The manual Dependency advisory QA workflow checks exact PyPI/npm versions against the fixed public OSV API, refuses unsupported registry origins and malformed or incomplete responses, and fails on any returned advisory. It sends only public dependency names and versions; no source or credentials. It is opt-in and does not increase the eleven engineering job count. Its actual result, image/JVM scans, SBOM/provenance, wheel hashes and independent security review remain required before production approval. The workflow has not been dispatched by this change.

Administrator enforcement, protected fixture-release environment, trusted registry/proxy setup, independent detector and repair labels, representative load/failure/restore tests and twelve signed external reviews remain outside repository-only completion. Do not represent this checklist or a synthetic pass as independent certification.

### Frontend dependency freeze

The actual artifact-derived frontend lock is now committed byte-for-byte (SHA-256 9645b3c8cb6f65cd4e4eb6d9f6323d84759fdaf93e77f6d88b9f849b8f8efb82). Its manifest matches package.json and all package entries use public npm registry HTTPS URLs and SHA-512 integrity. CI and Docker require npm ci; the advisory workflow requires the committed lock and no longer resolves a floating graph. This does not establish vulnerability clearance or Python wheel hashes.

The offline dependency gate validates npm lock metadata and direct manifest consistency before frontend installation; the Linux backend matrix checks the entire observed pip freeze inventory against the committed constraints, with drift failing the existing backend job. It does not cover enterprise runtime extras, Python distribution hashes, system packages or vulnerability clearance.

## Strict reviewer policy for higher maturity (version 2)

A version-2 independently frozen reviewer policy adds operational_limits: min_requests, max_p95_ms, max_error_rate (fraction), min_failover_trials, max_rto_seconds, max_rpo_seconds, min_alert_trials. The signed capacity artifact must report requests, errors, p95_ms, issuance_complete; availability must report trials, successful, lost_jobs, duplicate_mutations; disaster_recovery must report restore_integrity_verified, rto_seconds, rpo_seconds; observability must report alert_trials, delivered, sensitive_labels_absent. Counts and numeric limits are checked rather than accepting a generic signed passing assertion for these four gates. Branch governance must additionally attest independent_review_required, stale_approvals_dismissed and latest_push_approval_required. Candidate holdout must use the version-2 ranking policy. The existing version-1 format remains compatible, but should not be used for a 9.5+ architecture review. The strict verifier checks signed summaries, not the truth or representativeness of the underlying measurements; independent reviewers must collect and verify them. No production measurements, protection changes or independent sign-offs are created by this implementation.

## Security evidence closure

A real Docker pytest regression now verifies non-root UID/GID, effective/bounding capabilities, no-new-privileges, loopback-only networking, absence of a synthetic host environment sentinel, Docker socket and Git metadata, read-only source/image paths, and writable temporary storage. It only operates on a synthetic fixture, never actual credentials or a remote target. The Docker engineering gate runs the probe explicitly with an approved local image. This is defense-in-depth evidence, not an independent sandbox escape assessment or proof of VM isolation.

The separate dependency advisory workflow runs on dependency-policy changes and the security evidence branch (as well as manual dispatch). It sends only validated public package identities and versions to OSV, fails closed, and does not replace the eleven mandatory engineering gates. Any advisory findings, failed lookups, or absent scan are unresolved security acceptance blockers. Other runtime extras, JVM/system/image scanning and provenance still require independent review.

### Strict security/accuracy review policy version 3

Version 3 uses the version 2 operational limits and additionally checks the signed sandbox, supply-chain, data protection, identity and semantic evidence fields. Each of these artifacts must include review_evidence_sha256 (hash of underlying reviewed material) and unresolved_critical_or_high_findings=0. The required boolean fields are defined in _security_accuracy_report; all must be true. The reviewer must actually verify the underlying report and security scope. This is an acceptance format, not proof that those assertions are true or that any independent assessment took place. Earlier policy versions remain supported for compatibility. For target maturity require version 3 and independently frozen thresholds; do not issue signatures from synthetic CI.

## Runtime reliability continuation

A missing lease timestamp in a running job is treated as expired during admission and retry-budget/cancellation cleanup. Old lease tokens remain fenced. Dedicated QA PostgreSQL regression tests exercise this malformed-state repair and three abandoned independent worker processes with real lease expiration, reclaim, stale completion rejection and exactly one accepted completion. The isolated recovery drill also verifies restored idempotency and status constraints and unchanged rows after rejected mutations. These are synthetic QA checks, not production HA, RPO/RTO or load certification. No production databases, live credentials or remote systems are used by these fixtures.

### Reliability fixes and bounded assurance

Both candidate workflows at 10f660b0984448424d0ace3924b51def4388f69b passed enterprise QA and Docker but failed the new PostgreSQL recovery SQL probe because of malformed dollar quoting. The delimiter is corrected, a source-level regression added, and synthetic SQL diagnostics bounded. Actual PostgreSQL CI must still pass. Duplicate-patch evidence comparison now distinguishes boolean and numeric values to avoid accepting contradictory evidence. HTTP metrics always expose all six fixed status classes, including zero values, and concurrent observation accounting has regression coverage. These changes do not establish independent ranking accuracy, external alert delivery or production availability.

## Critical security and governance continuation

The source policy rejects pull_request_target/workflow_run triggers, unreviewed checkout ref/repository/credential overrides and mutable job-container images. OIDC rejects duplicate JSON header, claim and configuration fields before cryptographic verification. Existing signature and issuer/audience validation remain mandatory.

The separate Supply chain security QA workflow downloads the exact Linux matrix pins as wheels, verifies their METADATA names/versions, records SHA-256 locks per interpreter, and tests offline pip --require-hashes installation. This generates observed review candidates, not externally approved committed runtime locks. Review the hashes and freeze them before enforcing them for production. Enterprise extras, system packages, and other platforms are not covered by these wheel locks.

The image scan uses the upstream Trivy v0.77.0 Linux release asset with SHA-256 c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6, as reported by GitHub's release asset API. It builds and scans the actual local, enterprise and JVM fixture images, records immutable local image IDs and CycloneDX SBOMs, and fails on high/critical advisories or incomplete scans. No image is published. The scanner asset checksum is not a signature; scanned local images are not a signed production provenance attestation. Independently verify scanner publisher trust, advisory database coverage (including nested JVM cache), exact release artifact and provenance before approval. The separate workflow does not change the eleven existing mandatory engineering jobs; require its status checks in the administrator-controlled release rules.

Main governance remains a real external blocker. An administrator must enforce an active main ruleset with PRs, at least one independent approval, stale dismissal and approval of latest reviewable push, required up-to-date checks (release-acceptance, postgres-recovery-qa, dependency-advisories, and the supply-chain workflow jobs), no force pushes/deletions and no routine bypass. Configure fixture-release environment review before publication. Inspect effective settings after saving; a repository document is not enforcement. A path-filtered workflow must be made unconditional before requiring its check on all PRs. Do not change administrative settings using a CI token.

Security advisory and supply-chain workflows now run without path filters on all pull requests and on main/security-closure branch pushes. The source-policy gate refuses path filters and missing candidate PR events for these two named workflows. Require their actual successful checks in the main ruleset after the administrator verifies available check names. An unprotected branch can still bypass repository code policy; no ruleset change has been performed.

### Permanent Linux test matrix hash locks

All six artifact archives from candidate 602ac6948be76f879a8e6021edcd7aff801d26c3 (push 49244320065 and PR 49244327148) were checksum-verified and the corresponding lock bytes matched across events. The three committed constraints/ci-linux-py3.*-hashed.txt files match those observed artifact SHA-256 hashes exactly. Backend CI now installs these wheel dependencies with pip --require-hashes, then installs the project without resolving dependencies; the supply-chain QA fails on any regenerated hash drift. This scope excludes build-system dependencies, enterprise extras and other platforms. These are proposed locks for independent review, not production-wide clearance.

### Image security remediation (actual findings)

The checksum-verified Trivy artifact 16729754667, from candidate 602ac6948be76f879a8e6021edcd7aff801d26c3, reports 192 local (5 critical), 112 enterprise (2 critical), and 45 JVM (2 critical) high/critical finding rows. Rows are package/advisory pairs and can overlap across images; they are not unique vulnerabilities. Of these, 56 local, 21 enterprise, and 45 JVM rows list a fixed version. OS upgrades are now applied before installing additional runtime and JVM packages while retaining the reviewed pinned base image references. This is a remediation attempt for available distribution fixes, not a claim that the findings are cleared. Builds still use mutable distribution repositories; approved OS snapshots or reviewed patched base image digests are required for full reproducibility. Several Debian findings have no listed fixed version in this scan. Bundled npm, Python tooling, Maven/Gradle distribution and cache findings require separately reviewed upstream updates and compatibility tests. No vulnerability exclusions or ignore-unfixed flags are introduced. The high/critical scan remains a failing release blocker until fresh reports demonstrate clearance. No production image is published and no governance rules are changed.

### Verified security remediation checkpoint

The push artifact 16732205625 (SHA-256 329ab7622e4a0720add34e70258709702d5a30f2b841a6aa95e713bd4de2b5ab) is bound to candidate 2b3a18662113533cc31919337869b1faad7fc8c9. Following OS updates, high/critical finding rows decreased from 349 to 296: local 192 to 176 (5 critical remain), enterprise 112 to 96 (2 critical remain), JVM 45 to 24 (2 critical remain). Fixed-version rows remaining: 40 local, 5 enterprise, 24 JVM. These counts are not unique CVEs. Debian SQLite, zlib, glib, libxml2 and other inherited packages have no listed fix for some findings. The npm distribution and Java build tool distributions/caches need reviewed upstream replacements, not deletion of evidence or arbitrary replacement of internal JARs. Pip 26.3.1 is a candidate for the vendored msgpack/urllib3 findings, subject to official wheel hash and inventory verification. See https://pip.pypa.io/en/stable/news/ .

The read-only Security refresh evidence workflow resolves official candidate Docker registry digests (requiring Linux amd64 and arm64 manifests) and the observed PyPI pip wheel hash and vendor inventory. Candidate tags are Python 3.13 slim trixie, Node 22 bookworm slim, Gradle 9.9.4 JDK17 noble, Maven 3.10.2 JDK17 noble. It makes no Dockerfile edits, executes no downloaded wheel, and publishes no images. Candidates are not approved upgrades; review registry and publisher provenance, then rebuild, rescan, and run full offline adapter/browser and cross-platform compatibility gates before adoption. No security exceptions are introduced. Actual image scans remain blocking. Main remains unprotected; the connector has no administrative write access.

### Digest-bound runtime and JVM candidate refresh

Push and PR refresh artifacts 16731582862 and 16731368428 from b5ca803133d543c0d739a804d6a1f0cf0a76f739 have verified archive checksums and identical candidates.json bytes. The reported raw registry manifest hashes match the candidate image digests and each lists Linux amd64 and arm64 manifests. Adopt Python 3.13 slim trixie, Gradle 9.9.4 JDK17 noble and Maven 3.10.2 JDK17 noble at those exact digests in the draft candidate. Pin pip 26.3.1 to the observed PyPI wheel SHA-256 in constraints/runtime-pip-hashed.txt; the observed bundled inventory includes msgpack 1.2.4 and urllib3 2.8.0. The Node 22 bookworm image digest was unchanged; its npm findings still require remediation. The new Docker builds retain local/enterprise/browser and JVM fixture behavior; Gradle major-version and Debian distribution changes require full CI and actual offline adapter validation. Platform manifest presence is not architecture-specific runtime testing. Any incompatible or still-vulnerable candidate remains blocked; no vulnerability exclusions, publishing, or governance changes.

The latest completed push and PR image scan artifacts (16730954706 and 16730803473) independently report 176 local (5 critical), 96 enterprise (2 critical), 24 JVM (2 critical) finding rows, 296 total, unchanged from the preceding OS-upgrade scan. The earlier 349-to-296 change is a net count reduction of 53 (15.2%), not proof that exactly 53 distinct CVEs were fixed. Fresh scans are required to measure the effect of these replacements. Engineering CI and security acceptance are separate; do not claim production maturity or clearance based on passing engineering tests alone.

The image security workflow now emits summary.json from the exact checked-out revision and three report/image-ID pairs, requires a nonempty CycloneDX SBOM per image and the expected OS, Python, Node and JVM scan ecosystems for their respective profiles, separates high/critical counts and fixed-version availability, counts distinct advisory IDs separately from rows, and refuses malformed or missing evidence. This adds a conservative reporting gate without weakening Trivy's existing nonzero exit-code gate. Missing ecosystem coverage is an explicit validation failure, even when a scanner returns no finding rows. The SHA256SUMS file includes the generated summary. Security QA remains separate from production sign-off.

### Verified Trixie/JVM refresh outcome and pinned build backend

The push scan artifact 16731987877 (SHA-256 b7d5c232f5c5d31efac45ff22254d1e6e42423bb2fe6574dcdb0dcefb794c9e4) and PR artifact 16732820779 (SHA-256 29fcaf0f5d3b2695f3533c0086ee32e57cedebccf3fabb33b936cf829dc08cf1) were downloaded and independently checksum-verified. Push report revision dc8be3c4fd07f258d2ac12f20d05062738c9eef2 and PR checkout revision 1132fc376fd222548314a1298856bb1ba37298b7 report identical finding counts: local 134 (2 critical), enterprise 64 (0 critical), JVM 2 (0 critical); 200 finding rows total, 81 distinct advisory IDs, 39 rows with a fixed version listed and 161 without. This is a net decrease of 149 rows (42.7%) versus the original 349-row baseline. Both engineering workflows passed 11/11 on the PR head. Both image scans failed the strict gate, correctly. Report revisions and image IDs differ between push and PR checkout; matching counts do not prove identical image bytes.

Both Python runtime profiles reported setuptools 70.3.0 below the listed fixed version 78.1.1. Pin setuptools 81.0.0 to the SHA-256 published on https://pypi.org/project/setuptools/81.0.0/ alongside pip 26.3.1, assert installed versions during the build, and use the pinned installed backend instead of floating isolated build dependencies. 81.0.0 is a compatibility-conscious candidate rather than a claim of latest or universally secure version. Fresh scans and local/enterprise smoke tests must verify the remediation; the project dependency extras are not fully hash-locked by this change.

Residual local critical rows concern libxml2 (no fix listed by the scanner) and npm's bundled cross-spawn (fix listed). The remaining JVM findings are two plexus-utils versions in the offline Maven dependency cache. These require reviewed upstream toolchain/plugin updates and equivalent offline adapter tests, not arbitrary deletion of JARs or disabled npm functionality. Preserve the strict release gate and no vulnerability exclusions.

### Targeted npm distribution replacement

The published upstream npm v11.21.3 package manifest and package-lock establish Node compatibility (^20.17.0 or >=22.9.0), newer bundled brace-expansion, ip-address, pacote and sigstore, and cross-spawn marked development-only in the upstream lock. The candidate archive integrity was observed in a public downstream lock (https://gitea.sickgaming.net/CopyBot/mediacms/blame/branch/main/package-lock.json); it is not treated as authoritative by itself. The build fetches official registry metadata, requires exact identity, tarball origin and matching committed SHA-512, downloads the bounded archive without redirects, verifies bytes, and extracts the official npm distribution into a separate clean prefix. The runtime copies that distribution rather than the older base-image npm, preserving npm/npx functionality. Docker smoke tests assert both executable versions. npm's upstream lock still bundles tar 7.5.22, which has reported high-severity findings, so this is partial remediation, pending exact-image scans and compatibility tests. No CVE ignore rules or manual bundled-library substitutions. See upstream https://github.com/npm/cli/tree/v11.21.3 .

### Maven offline cache remediation

Apache's dependency reports identify maven-clean-plugin 3.5.0 as using plexus-utils 4.0.2 and maven-resources-plugin 3.5.0 as using 3.6.0. The synthetic QA fixture now pins those plugin versions explicitly and overrides their plugin dependencies to the respective patched 4.0.3 and 3.6.1 versions identified in the scan and GHSA-6fmv-xxpf-w3cw. The real native and offline red/green integration uses the exact same committed POM rather than duplicating it. The cache is rebuilt normally from the reviewed fixture; no vulnerability-bearing JARs are arbitrarily removed or ignored. Other transitive consumers may still resolve these versions. Fresh image scans and Maven offline red/green tests must demonstrate clearance. No customer POMs are modified. See https://maven.apache.org/components/plugins-archives/maven-clean-plugin-3.5.0/dependencies.html and https://maven.apache.org/plugins/maven-resources-plugin/dependencies.html and https://github.com/advisories/GHSA-6fmv-xxpf-w3cw .

### Residual setuptools and libxml2 evidence

The completed push/PR scan archives 16733293580 and 16734526701 have matching recorded SHA-256 digests and both still report 200 high/critical rows (2 critical), unchanged after the setuptools upgrade. The SBOM includes setuptools 81.0.0 at installed site-packages and an additional 70.3.0 component attributed to an inherited layer without a FilePath property. Do not treat this as fixed or dismiss it as stale metadata without evidence. The image-security workflow now runs a bounded, non-root, read-only, network-isolated inventory in both actual application images, recording installed pip/setuptools distributions, matching metadata and wheel paths, installed libxml2 versions and direct Debian-package dependers. These JSON reports are included in SHA256SUMS. No package files or vulnerability findings are removed. Debian currently reports CVE-2026-6653 as affected in Trixie without a published distribution fix (https://security-tracker.debian.org/tracker/CVE-2026-6653). Upstream backport or alternative supported base needs independent review and browser compatibility verification; no unsupported package mixing or exception is introduced.

### 9.5+ acceptance checkpoint: measured security and build reliability

Push and PR artifacts 16734776305 and 16733514033 (archive SHA-256 b174115f6bb86f0a3231594b6b9ad0ecdfdf77069e2bd1408e37f87ddbdde98e and ff203768036327aeb351abfc10afd8ea7174a409b627943b2d2b2821a83d26a3) match GitHub's recorded checksums and independently report 185 high/critical rows: local 121 (1 critical), enterprise 64 (0 critical), JVM 0. There are 68 distinct advisory IDs and 24 rows with fixed versions listed. Relative to the original 349 rows this is a net reduction of 164 (47.0%). The isolated runtime inventories show installed pip 26.3.1 and setuptools 81.0.0, and only the listed metadata/wheel paths in the traversed roots. They do not establish that inherited scanner components are false positives. Local libxml2 is depended on by libllvm19; no unsupported removal or exception is authorized. Both scans fail overall. The engineering push Docker job failed on Maven Central HTTP 429 resolving maven-clean-plugin 3.5.0, not a demonstrated adapter correctness error. Security QA now builds the same committed JVM fixture through the same pinned Buildx action and cache scope as engineering CI. This enables reuse of successful dependency preparation where GitHub's cache visibility permits it. Both consumers continue their own scan/adapter gates, no downloaded third-party cache is imported, and no tests are skipped. Cache reuse is not guaranteed or a substitute for reviewed immutable fixture publication.

### Strict 9.5+ review policy v4

Version 4 retains v3 security/operational requirements, adds the five security CI job names to each signed exact-CI export (push, PR, main) and branch required-check evidence, and requires frozen_holdouts with candidate_holdout and detector_holdout each containing dataset_sha256 and policy_sha256. Supply the four files <gate>.dataset.json and <gate>.policy.json in the local evidence bundle. The verifier reads bounded bytes, verifies the externally trusted digests, rejects ambiguous JSON, evaluates private temporary copies without executing fixture code and compares the complete computed report with the signed report. No source is uploaded. Positive detector abstentions now count in the recall denominator (while evaluated sample and coverage gates remain). Old policy versions remain supported, but v4 is the proposed 9.5+ acceptance contract. Synthetic regression signatures are not genuine independent acceptance. Real independent labels, thresholds, reviewer keys and production evidence remain required.

### Concurrent queue integrity evidence

The dedicated PostgreSQL enterprise QA job now exercises four tenants, 24 distinct synthetic jobs, 48 enqueue requests (including idempotent repeats), eight concurrent worker threads, six batches of four leases, and 48 completion attempts. It asserts tenant and cluster caps, no lost or duplicate accepted completions, terminal states and empty queues. A required JSON artifact records observed counters and elapsed wall time without tenant IDs, credentials or source. This is an isolated contention regression, not a production scan throughput benchmark, failover test or measured latency SLO. Its results are pending exact-candidate CI.

### Queue contention correctness checkpoint

The PR run 49255053803 produced artifact 16736160498 with verified SHA-256 e8f3a46a000bda4976c431bb07ab4205728cd6a20baf0162e0fad75e7b6c138a: 24 accepted completions, zero lost jobs and duplicate completions, maximum cluster/tenant active leases 4/2, wall time 1.338101 seconds for the synthetic queue workload. Push run 49255042679 failed because the test assumed exactly four eligible claims per batch regardless of remaining per-tenant queue distribution. The test now computes the eligible capacity from the queued counts and per-tenant caps before each batch, requires all eligible slots filled, a bounded drain, observed peak cluster capacity four, and all original completion invariants. No production scheduler behavior or release check was weakened; fresh push/PR evidence remains necessary. Wall time is not a production throughput or latency claim.

### Operational monitoring acceptance

Added per-instance HTTP 5xx ratio alerts (five percent sustained for five minutes with at least one request/second), scrape failure alerts for the explicitly configured `veriops` job, and Grafana error ratio and target-health panels. A checksum-pinned upstream Prometheus 3.17.0 promtool archive (GitHub asset SHA-256 9a73a05033c76ccec9dba2285eabdd897d347186908fa79417356f915fdb9427) is verified before extraction, then required by enterprise CI to check and simulate actual PromQL rules, including healthy/idle/low-volume cases and sustained failures. These are proposed thresholds, not approved production SLOs. Actual Prometheus scrape, alert manager delivery, access controls and deployment remain unverified. No live monitoring service is changed.

### 9.5+ operational evidence continuation

Candidate 806655676ffa4c2cf876c329bba213e1868018c6 produced checksum-verified push/PR queue artifacts 16736731380 and 16735896337: 24 accepted completions each, no lost or duplicate completions, peak cluster/tenant concurrency 4/2, and successful promtool simulations. The verified PR image report 16737050037 still contains 185 high/critical rows (one critical, JVM zero). The new Alertmanager v0.35.1 Linux release asset is pinned to its reported SHA-256 626bb9ae4486e14044705a6d6a0394f2ad8e3bf40df918f18f15b3d3775aa069. Enterprise QA now requires actual delivery of four synthetic alerts through Alertmanager to a loopback-only webhook, validates labels and exports only counts and timing. No external notifications or secrets. The isolated PostgreSQL drill additionally restores a second snapshot containing queued and expired-lease jobs and compares exact persisted state, including idempotency and lease metadata. It does not execute production failover or measure production RPO/RTO. These additions require fresh CI; external production acceptance remains independent.

### Actual synthetic scan workload

Enterprise QA now submits eight committed-source inventory requests through the authenticated FastAPI ASGI application, uses four real worker threads with PostgreSQL leases and two tenants, and retrieves every terminal result. Each scan must report 40 files and zero skips (320 file instances). Sixteen request samples are timed, with nearest-rank p95, scan wall time and exact completion counts exported to a required CI artifact. No arbitrary production SLO or large-repository accuracy claim is made from this small in-process workload. Real representative repository sizes, workload mix, network latencies and independent SLO limits must still be supplied. No production database or remote source repository is used.

The original logical-restore timing is captured before the second interrupted-work scenario, so the two reported restore durations do not overlap. Both are synthetic drill timings only.

### Enterprise role workspace

New administrator and QA roles preserve legacy operator/viewer credentials through the `veriops-enterprise init` schema migration. Admin is tenant-scoped, may import a pre-provisioned standalone checkout beneath VERIOPS_REPOSITORY_ROOT/<tenant>/<relative-path>, and issue/revoke QA/operator/viewer credentials. Admin bootstrap remains CLI-only (`veriops-enterprise key-create TENANT --role admin`). QA/operator/admin may queue scans, cancel runs and request candidate verification only with the existing independently approved exact commit and immutable worker image. Viewers read/export only. The browser authenticates through /v1/me using memory-only bearer tokens (issued tokens or configured OIDC access tokens; no password form or interactive IdP redirect). Local administrator candidate approval/revocation remains CLI-only. Host checkout directories must be provisioned and writable only by trusted operators, not tenant-controlled filesystem writers. No enterprise remote clone or arbitrary path import is added; the existing local workspace Git connector remains separate. The four-role API regression and live browser regression are required in enterprise QA; new CI results pending.

### Enterprise functional expansion

Remote import is opt-in (`VERIOPS_ENTERPRISE_REMOTE_IMPORT=1`) and requires a provisioned tenant repository directory, trusted operator-controlled filesystem and externally enforced storage quota. It supports shallow explicit-branch HTTPS imports from public DNS addresses for GitHub, GitLab and Bitbucket; private repository read credentials may be supplied transiently via the existing askpass broker. No arbitrary URL, redirects, submodules, file protocol or executable trust is enabled. The tenant QA Lab offers ten committed-revision operations with scoped evidence and audited access; active target tests, AI provider/project profiles, workspace grouping and operations that currently use mutable HEAD are not exposed through this endpoint. Candidate verification remains separately gated.

Interactive SSO is opt-in through VERIOPS_ENTERPRISE_SSO_CONFIG JSON with authorization_endpoint, token_endpoint, client_id, redirect_uri and scope. Configure a public browser client with authorization code + S256 PKCE, HTTPS callback /enterprise, CORS token endpoint and a JWT access token satisfying the existing pinned issuer/audience/client/static principal verifier. Only ephemeral state/verifier are kept in sessionStorage during redirect; no bearer token is persisted, no client secret is used, and the callback query is removed before exchange. This configuration needs a real IdP and TLS deployment for complete validation. The existing token login remains available.

The enterprise QA Lab also exposes immutable-revision integration and declared-contract analysis, bounded static profiling, review-only runtime security templates, offline acceptance-criteria verification and redacted incident planning. Live Jira and arbitrary active target operations are not exposed; repository-specific runtime approval and tenant-specific external service credentials are separate operational controls. Request validation no longer echoes raw submitted inputs. QA results are bounded, redacted and exportable; they are not stored as durable worker runs.

### Consolidated hardening checkpoint

Production mode (`VERIOPS_PRODUCTION_MODE=1`) requires a configured restricted tenant DSN and repository root and runs the existing RLS checks at startup; this does not yet split all privileged service roles. New opaque credentials expire after 90 days by default (1–365 days), legacy undated keys remain compatible only outside production mode, and API audit mutations are attributable to opaque credential IDs or issuer/subject hashes. This is credential attribution, not a complete human user directory. Enterprise ingress adds a 1 MiB streamed write-body cap and bounded global/per-credential token buckets per process; deployment-level distributed quotas, timeouts and request concurrency limits are still required. The SSO browser fixture now navigates from a synthetic IdP document rather than relying on interception of a redirect chain. Actual IdP validation remains independent.

Durable QA uses the existing tenant queue, immutable project revision, idempotency fingerprint, lease fence, pending and cluster caps and cancellation. The UI submits `/v1/qa-runs` and inspects actual stored run evidence. Legacy `/v1/qa-lab` remains non-production compatibility only. QA input is private and best-effort redacted before persistence; do not submit secrets or regulated incident data. Deploy API and workers together after schema migration (old workers cannot process QA jobs). The existing remote importer is still synchronous; a separate secret broker and import worker are required for durable private-repository imports.

Project administration now supports tenant-scoped rename, non-destructive archive/restore and reading the approved checkout's current revision. Archive rejects active jobs and prevents new submissions while retaining evidence. It is not network synchronization or deletion. Cursor APIs `/v1/runs/page` and `/v1/events/page` return bounded metadata with tenant isolation, stable ordering and search for runs. UI can extend loaded run history, and completed evidence stops automatic detail polling until manual refresh. No new object storage or database pool is assumed.

Exact completed scan finding reviews now have versioned dispositions, notes, evidence digests and attributable audit events. Viewer reads, operator/QA/admin ordinary triage, and admin-only risk/false-positive dispositions are enforced on the server. A disposition is not proof of resolution, a cross-revision identity, a user assignment, or a release waiver. Enterprise final runtime removes the pip/setuptools package-install toolchain after successful dependency checks, while local retains required adapters; Docker build and fresh strict image scans must prove the actual effect. No scanner exclusion is introduced.

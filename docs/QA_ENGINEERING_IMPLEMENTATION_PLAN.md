# VeriOps engineering closure plan and improved acceptance criteria

**Goal:** 100% of the explicitly supported requirements verified with exact-revision evidence, zero unresolved release blockers, and a separately reviewed architecture maturity of at least 9.5/10. The score is a target, not a measured current score. No scanner can guarantee all possible defects are found.

## Delivery sequence and task ownership

All task IDs refer to the machine-readable QA acceptance matrix. Roles below are proposed accountable roles, not assigned individuals. Every task needs a revision, run ID, observed test results and reviewer before closure.

| Phase | Tracks | Engineering tasks | Exit evidence | Accountable role |
|---|---|---|---|---|
| 1 | QA-01, QA-12 | Inventory endpoints, required/optional fields, type/range limits, immutable IDs; enumerate malformed/missing/extra fields, auth/RBAC, cross-tenant access, idempotency and failure states; reject ambiguous requirements; map user stories to assertions | Full supported request and error matrix, with no skipped mandatory checks | QA + systems analyst |
| 2 | QA-02, QA-03 | Pin repository, policy and analyzer version; normalize and validate native report contracts, recalculate derived metrics, test tampering and unavailable tools; compare local sync and enterprise workers | Every declared operation has positive/negative/schema/revision tests and exact-run report evidence | Software architect + QA |
| 3 | QA-04, QA-05 | Normalize observation identity, preserve columns and distinct rules; deduplicate per collection without deleting native evidence; reconcile JSON, Markdown, XLSX and SARIF; test unknown locations and formula injection | Raw = unique + duplicate + rejected, zero duplicate actionable IDs, export parity, no confidential payload disclosure | Analysis + frontend |
| 4 | QA-06, QA-13 | Publish supported language/rule pairs and known limitations; independently label frozen positives/negatives, abstentions, cross-language cases; run exact detectors, analyze false positives/negatives by stratum | Independently reviewed holdout with strict v2 policy, digest-pinned dataset and confidence bounds | Independent QA + analyzer owners |
| 5 | QA-07, QA-08 | Use strict live-ranker v3; freeze independently labeled tournaments; extend original detector replay and negative controls, actual runtime repair harness, permission-scoped review/apply/rescan in disposable repositories | No unverified candidate selected, rank metrics and full behavioral test evidence, exact finding/patch/revision links | Remediation + independent QA |
| 6 | QA-09 | Exercise admin, QA, developer/operator and viewer journeys where implemented; import, scan, filter, export, inspect, compare, approve, cancel, retry, rescan; assert prohibited actions fail | Role × operation × result-state browser/API matrix; keyboard and accessibility checks | UX + QA |
| 7 | QA-10 | Benchmark mixed and signed-only full authorization paths on approved staging, test replay/expiry/concurrency and overload; capacity, failover, restoration, telemetry and latency | Required path p99 <5ms, no unexpected outcomes, image/workload identity, RTO/RPO and independently reviewed SLO results | SRE + security |
| 8 | QA-11 | Consolidate exact-head fixes, run full CI, verify image and dependency scans, inspect actual branch rules; independently sign release evidence and verify strict v4 trust policy plus QA floors | All mandatory evidence accepted, no bypass, no unapproved HIGH/CRITICAL findings, post-merge verification | Release + independent reviewers |

## Improved quantitative requirements

| Metric | Required threshold | How to verify |
|---|---|---|
| Declared supported requirement coverage | 100%, no missing/skipped required tests | Matrix mapping to observed test results + independent scope review |
| Input authorization and tenant isolation | Zero unauthorized accepted operations | Positive/negative API and role matrix, concurrent/stale tests |
| Result identity and count integrity | 100% applicable comparisons; zero invalid data silently accepted | Exact revision, source and policy bindings; tamper tests; observation conservation |
| Duplicate actionable findings | Zero identical observation identities | Exact evidence identity; retain independently sourced/correlated findings |
| Export equivalence | 100% identity/count reconciliation in supported formats | Read exported bytes back; verify schema, finding IDs and digest; report omitted/unlocated rows |
| Detector precision / recall | 95% Wilson lower precision, 90% Wilson lower recall per language/rule | Frozen independent holdout, minimum 100 positive and 100 negative cases per stratum; abstentions included conservatively |
| Detector negative failure | 95% Wilson upper <=5%, coverage >=99% | Include negative abstentions in failure rate; no omitted unsupported strata within declared supported scope |
| Candidate Top-1 / Top-5 | Wilson lower >=90% / >=98% | Strict v3, >=200 positive tournaments; re-run live eligibility checks |
| Candidate safe rejection | Wilson lower >=99% | >=400 negative tournaments, no unknown gate promoted |
| Ranking quality | MRR and nDCG@5 >=0.90; positive abstention <=5%; incorrect winners <=1% | Frozen labels, exact ranking, no scoring of missing evidence as successful |
| Runtime authorization | p99 <5ms for every required request path | >=1,000 samples per path, concurrency >=8, full boundary, exact image/workload, zero unexpected decisions; separately report signed-only and mixed workloads |
| Release safety | All exact-revision mandatory checks pass; no unapproved HIGH/CRITICAL | Actual CI artifacts and image digests; no waivers or synthesized approval |
| Recovery and operations | RTO <=15 min, RPO <=5 min; availability >=99.9% and API p95 <=200ms where applicable | Approved representative environment, workload/window and independently reviewed recovery/observability evidence |

The sample floors are proposed engineering thresholds. A zero-failure small authored fixture is not an independent accuracy measurement. Candidate v3 permits up to 1,000 bounded tournaments so the proposed sample minima can meet the Wilson bounds; the evaluator retains its 4 MiB input budget. Choose adequate sampling and scope before freezing labels.

## Executable verification

- Run the dedicated targeted workflow. It generates JUnit and an exact-revision QA traceability artifact from observed tests.
- Run `python scripts/check_qa_acceptance_policy.py --detector <frozen-detector-policy> --candidate <frozen-candidate-policy>` before independent evaluation. The policy check validates threshold floors only, not results.
- Evaluate the exact frozen datasets using the existing holdout evaluators; preserve raw outcomes, dataset and policy digests, and independently signed reviews. Do not synthesize labels or signatures.
- Use strict signed release review v4 with trusted policy digest and the independent QA minima as additional closure gates. Legacy candidate policy results are historical comparisons, not sufficient for this plan.
- Full CI, Docker and security must be green on the consolidated candidate and current main. A report of authored regression passing is not a production authorization.

## Explicit residual scope

Whole-program dynamic behavior, arbitrary framework support, complete exploitability, all possible patches and independent production workloads are not established by this implementation. Track the unsupported scope explicitly. QA-06, QA-07, QA-10 and QA-11 cannot be closed using self-authored evidence alone. The operational and semantic scope must also be independently accepted. No automatic release approval is generated by the matrix or minimum-policy validator.

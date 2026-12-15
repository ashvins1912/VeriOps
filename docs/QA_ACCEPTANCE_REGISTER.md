# QA architecture acceptance register

Scope: committed-source analysis, local authorized QA, tenant-scoped enterprise QA, remediation candidates and report exports. The target is 100% of declared requirements verified with explicit unsupported scope. This is not a claim of perfect detection on arbitrary software.

| ID | Priority | Requirement / implementation | Mandatory closure evidence | State |
|---|---|---|---|---|
| QA-01 | P0 | Strict per-operation input, type and authorization validation | Positive, negative, boundary, malformed, stale and cross-tenant request tests for every endpoint | Partial |
| QA-02 | P0 | Immutable source snapshot, analyzer identity and policy provenance | Replay same commit and policies, compare deterministic evidence, refuse mixed revisions | Partial |
| QA-03 | P0 | Validated operation-specific report envelope | Catalog coverage, missing-field/tamper tests, real execution of all 28 enterprise operations, local active and inactive routes | Candidate |
| QA-04 | P0 | Exact deduplication, preserve distinct rules, columns and source evidence | Conservation of raw/unique/rejected counts, permutation tests, no duplicate finding IDs, no invented coordinates | Candidate |
| QA-05 | P0 | Actionable and safe exports | JSON, Markdown, XLSX, SARIF native and derived contracts; round-trip IDs/counts, formula injection and redaction tests | Candidate |
| QA-06 | P0 | Detector accuracy by language/rule | Frozen independent labels, precision >=95%, recall >=90%, false-positive rate <=5%, abstentions and confidence intervals | Evidence missing |
| QA-07 | P0 | Candidate correctness and ranking | Original RED/GREEN, negative mutation controls, regression, top-1 >=90%, top-5 >=98% on independent tournaments | Partial |
| QA-08 | P0 | Source-to-remediation-to-rescan traceability | Exact finding/patch/revision, authorization, no silent resolution; stale and rejected candidates cannot apply | Partial |
| QA-09 | P1 | Enterprise operational UI and historical report review | Browser tests for role-specific filters, exports, evidence details, comparison, approval and retry/cancellation | Partial |
| QA-10 | P0 | Runtime and security gates | Signed approval p99 <5ms for every workload path; negative authorization tests; isolated production-like throughput, RTO/RPO and availability | Evidence missing |
| QA-11 | P0 | Supply chain and release | Exact revision CI, zero disallowed vulnerabilities, Docker smoke, branch protection, independent signed acceptance | Pending candidate |
| QA-12 | P1 | Comprehensive requirements coverage and error handling | Trace every supported user story to test IDs and evidence; error/timeout/unavailable/abstention are not pass | Partial |
| QA-13 | P1 | Semantic depth and expanded runtime repair | Supported language/rule coverage catalog, independent fixture tests, unresolved dynamic calls surfaced, no blanket auto-fix claims | Partial |

## Result acceptance invariants
- A completed task is not necessarily a verified defect or a passed acceptance gate.
- Preserve native evidence separately from a derived deduplicated review. Only identical observations within the same collection are collapsed. Correlated findings and distinct coordinates remain visible.
- Never invent coordinates, confidence probabilities, source evidence, independent labels or production certification.
- Count assertions must conserve input observations; exported finding identities must agree across actionable formats.
- No target execution outside existing authorized, disposable isolation; no weakening of security or role gates.
- Unavailable, unsupported, omitted or partially evaluated scope must be visible to the operator.
- A hash validates integrity relative to a reference, not authenticity or real-world correctness.

## Closure process
Close P0 before release, retain explicit P1 exceptions only with independently approved scope. Each closed item requires exact revision, test/workflow ID, artifact digest, expected and actual result and independent reviewer for release. Do not assign 9.5+ maturity until all mandatory acceptance requirements have measured evidence. No production traffic or private customer data is needed for authored regression tests; representative independent corpora and approved staging environments are separate prerequisites.

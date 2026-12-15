# DeepSystemAnalyzer — incremental delivery and acceptance

Status: experimental foundation on a review branch. All findings are static review leads. No claimed production accuracy, universal integration verification, or execution permission.

## Run locally

Use a committed checkout or a pre-connected project from the existing allowlisted GitConnector (HTTPS GitHub/GitLab/Bitbucket and explicitly configured hosts; existing shallow branch/tag/commit support). Do not automatically follow repository URLs, run hooks, or probe external endpoints.

    veriops deep-system --root /approved/checkout --name orders --knowledge-registry /private/graphs --format graph --output orders-graph.json
    veriops deep-system --root /approved/client --name client --knowledge-registry /private/graphs --peer orders:FULL_COMMIT_SHA --output analysis.json
    veriops deep-system --archive /approved/input.zip --name imported --format graph --output graph.json
    veriops deep-system --directory /approved/local --name local --format sarif --output findings.sarif
    veriops deep-system --root /approved/checkout --name orders --base FULL_BASE_SHA --knowledge-registry /private/graphs --peer client:FULL_COMMIT_SHA

Create the registry outside analyzed repositories, owned by the operator with mode 0700. It stores graph metadata and bounded contract summaries, not source file contents; metadata can still be confidential and must not be publicly uploaded. Each immutable snapshot has an integrity digest (not a signature). No tenant-facing registry API exists in this slice. ZIP/tar members are streamed/read without extraction; symlinks, traversal, special files, encryption and excessive sizes are rejected. Non-Git inputs are content-addressed and require a stable operator-owned directory. Commit scans reuse existing bounded Git blob handling. PR/MR base/head can be supplied once the commits are available locally; direct provider PR discovery is not implemented here.

## Four-layer design and scope

1. Ingestion: deep_ingest.py supplies committed, directory, archive sources with bounds. Existing GitConnector handles approved remote checkouts; no SSH/OAuth/App changes or organization auto-discovery.
2. Parsing: Python built-in AST plus opt-in Tree-sitter syntax adapter for known grammar packages. Candidate-only Linux CPython 3.13 QA pins Tree-sitter, JavaScript/TypeScript/TSX/CSS grammars and Z3 wheel digests in constraints/deep-native-linux-py3.13-hashed.txt; the dedicated step must execute real native tests. Other grammars remain opt-in and unverified. Install only in a trusted analyzer environment outside untrusted checkout paths. PyPI checksums establish file identity, not independent provenance or vulnerability clearance. Default release dependencies remain unchanged; unavailable and syntax errors are explicit coverage gaps. Syntax is not type, DOM/CSS or dataflow semantics. No imports from analyzed source.
3. CPG foundation: deterministic file and syntax nodes, AST_CHILD, bounded CFG_POSSIBLE_NEXT, DECLARES, conservative Python DIRECT_CALL_CANDIDATE and straight-line LOCAL_DEF_USE_CANDIDATE, cross-project HTTP_CONTRACT_CANDIDATE links; private immutable snapshot registry. No general interprocedural DFG or incremental parser cache yet. File digest comparison plus reverse explicit HTTP and conservative direct call traversal reports affected local and peer files; full regression is mandatory.
4. Rules: literal Python requests/httpx calls with unambiguous import and bounded Tree-sitter JavaScript/TypeScript/TSX fetch candidates, absolute URL and literal dicts; direct OpenAPI server/path/method matching, required body/headers/query, flat property type/nullability/length and strict extra fields, timeout and explicitly disabled TLS verification review leads. Dynamic calls, auth validity, parameter schemas, refs, composite/nested schema and ambiguous matches are unresolved. Z3 optional only for statically false literal branch constraints, 100ms timeout; absent solver is not SMT proof. SARIF and JSON preserve source and target contract identity; unknown line is null. No automatic patch or executable target test generated. JavaScript fetch and CSS findings remain bounded static review leads; computed DOM layout, global bindings and runtime network behavior are not established.

## Requirement traceability and remaining acceptance

| Module | Implemented in this slice | Remaining mandatory engineering and acceptance |
|---|---|---|
| L0 | Committed blobs, non-extracting archives, local content identity, explicit private snapshots | Provider PR/MR, SSH/App auth, secure upload/API tenant registry, cross-repo authorization, lifecycle/quotas, incremental cache |
| L1 | Python AST, optional syntax-only Tree-sitter adapters | Remaining grammar locks and parser ABI tests, normalized types/symbols for all languages, CSS/SQL/Prisma/GraphQL/Protobuf semantics |
| L2 | Bounded AST, simple CFG, direct Python call and local def/use candidates, explicit HTTP links | Interprocedural CFG/DFG, binding-aware calls, DOM and DB schema edges, graph DB/indexes, incremental transaction parity |
| A | Flat literal HTTP JSON contract drift | Controller-service-ORM flow, DDL nullability/precision, DTO/frontend mapping, gRPC/broker/status handling |
| B | Literal numeric zero divisor, static false literal guards | Exceptions, general abstract domains, floating promises, resource/lock and transaction proof |
| C | File-level diff and reverse explicit HTTP/direct-call impact | Function signature/side effects, transitive call closure, co-change history, N+1 and timing/transaction changes |
| D | Parsed CSS fixed-width and 100vh local declaration review; JSX syntax nodes | Computed CSS/stacking/overflow/responsive, nullable UI bindings, real viewport verification |
| E | Required declared auth header review, timeout and disabled TLS verification leads | Multi-hop taint, source/sink/sanitizer modeling, BOLA/BFLA, sessions/TLS/crypto, security fixture and independent review |
| F | Explicit multi-project literal HTTP/OpenAPI, missing/extra fields and types | SDK/tools/webhooks/gRPC/GraphQL/events, UI props/providers, complete parameter constraints, environment/auth/resilience evidence |
| G | Optional bounded literal SMT, structured JSON/SARIF, review-only findings | General symbolic path translation, CWE/OWASP mapping, syntax-preserving scoped patches and actual RED/GREEN full regression |
| Benchmark | Authored synthetic multi-project regression tests | Independent frozen positive/negative corpus, per-language/rule confidence bounds, recall >=95%, false positive rate <=5%, abstentions and coverage |

### Engineering gates
- No production scanning, target execution, live external discovery, credentials, automatic patching, or deployment in this feature. Keep existing sandbox and review controls.
- Required full CI, dedicated synthetic tests and security scan on exact integrated revision. Do not infer independent detection quality from authored examples.
- Independent frozen corpus with labeled positive/negative cases per supported rule/language and reviewed representativeness; report TP/FP/FN/TN, abstentions, denominators, 95% Wilson intervals. Target >=95% lower-bound recall and <=5% upper-bound FPR (proposed strict acceptance). Missing labels or unsupported scope cannot pass.
- Each patch family must use isolated reviewed fixtures, exact source and patch digest, original detector RED/GREEN, negative controls, behavioral RED/GREEN, full regression and explicit approval. No synthesized labels or signatures.
- Track complete user specification against individual implemented/reviewed test IDs; 100% means explicitly approved supported scope, never arbitrary runtime behavior.

## Extended bounded analysis passes

`deep_passes.py` reuses the existing declared TS/FastAPI/SQL/event lineage analyzer, binding-aware discarded coroutine and loop DB inspection, and explicit service manifest format. Adds declared lineage nodes/edges, cross-project Kafka/RabbitMQ/gRPC/GraphQL/HTTP flat producer/consumer checks, literal environment references versus dotenv examples, swallowed exceptions, literal empty indexing, discarded file handles, and syntactic top-level signature/effect diffs. All remain review leads; runtime calls, actual broker schemas, complete CFG/taint, effective DB schema, deployment bindings and patch behavior are not certified. Missing declarations and ambiguous providers remain unresolved.

## Application integration and scoped repair handoff

The local and enterprise QA Lab now expose `deep-system` for one authorized committed checkout. The same operation catalog, revision validation, durable enterprise queue and result envelope apply. The evidence panel exposes graph counts, findings, integration checks and coverage gaps. Cross-project registry selection remains CLI-only; there is no cross-tenant registry access. Graph snapshot schema is now `deep-system-v2`; regenerate v1 snapshots in a reviewed registry. A narrow Python mutable-list-default finding may expose an exact existing detector target and deterministic candidate patch digests. The local UI can select it for the existing scoped repair workflow, which still requires explicit consent, reviewed Docker sandbox image, exact source and original detector replay, and isolated RED/GREEN evidence. This does not run target code or authorize execution by default. Existing test suites require reviewed full recipes; no new generalized AST fix family is certified.

## Frozen fixture benchmark

`veriops deep-benchmark --dataset /private/holdout.json --dataset-sha256 FULL_SHA256 --output benchmark.json` evaluates operator-supplied bounded source fixtures without executing target code. Each record has `id`, `rule`, `expected` (boolean), and `projects` (object mapping project IDs to file-path/source objects). Duplicate/contradictory cases are rejected. Reports per-rule TP/FP/FN/TN, positive/negative abstentions, precision, recall, FPR, coverage and conservative Wilson endpoints. The strict observed gate requires all supported benchmark rules and at least 100 positive and negative cases per rule, >=95% Wilson lower recall, <=5% conservative negative-failure upper bound, and >=99% coverage. No label independence or production approval is asserted. Independent reviewed corpus and expanded rule/language coverage remain external acceptance requirements.

## Additional restricted source-to-sink review

The supplementary pass follows direct Flask request sources through straight-line local assignments and string concatenation/formatting to explicit shell, URL and query-text sink candidates. It deliberately abstains at unmodeled control flow or unknown calls and does not mistake a parameter passed separately to a constant SQL statement for interpolated query text. This is not a general sanitizer, interprocedural taint or BOLA/BFLA proof. The benchmark input ceiling allows the strict minimum per-rule sample counts to fit.

## D1/D2: restricted JSX layout review

Native Tree-sitter JSX extraction recognizes literal inline style objects on intrinsic elements. The pass reports declared intersecting same-mode sibling rectangles, direct child/parent/sibling z-index traps, and dynamic text in fixed-width overflow-hidden containers without local truncation/wrapping declarations. Spreads, class-based styles, dynamic values, unknown selectors, actual browser containing blocks and computed layout remain unverified. Positive and negative native fixtures are required; this is not a computed CSS cascade or visual overlap proof.

## Restricted local abstract interpretation and SMT

`deep_abstract.py` tracks straight-line known integer, None and empty sequence local domains. It detects local zero divisors, null dereferences and empty sequence indexing with definition-to-use coordinates. With the locked Z3 dependency, simple known-integer branch comparisons are checked for satisfiability before traversing a branch. Unknown calls, nonlocal/global bindings, unsupported statements, post-branch merges and excessive depth abstain. This is not general symbolic execution. Direct snapshot input now has deterministic source ordering, case-insensitive path uniqueness and byte/file bounds.

## Evidence integrity gate

The graph verifier now validates graph cardinalities, expected fields, node identity, location membership, edge kinds and referential integrity, finding uniqueness, source/revision binding, non-execution claims and scoped handoff identity. Rehashing a malformed object does not establish valid evidence. The QA envelope also rejects unsupported runtime and repair-authorization claims even when its internal report digest is recomputed. This is structural integrity, not an independent signature or proof that source analysis is correct.

## Task-level acceptance register

`docs/deep_system_acceptance.json` covers all 21 A1–G3 tasks and all 12 prioritized phases, with the implemented subset, exact regression test IDs and remaining acceptance. `scripts/deep_acceptance.py` reads both unit and native JUnit evidence for the exact revision and rejects missing, failed, skipped or ambiguous mapped tests. Its CI artifact is `scan-validation/deep-acceptance.json`. Even a fully green mapped regression gate does not close the broader tasks or approve release; independent evidence and remaining engineering are required.

## Resource and deployment declaration review

The bounded runtime pass adds builtin file handle acquisition/return, explicit close after potentially throwing operations, and context-manager/finally negative controls. Escaped handles, complex ownership, locks and DB transaction lifecycle remain unresolved. Selected Compose and single-document Kubernetes declarations produce name-only candidate environment links; no dotenv values, secret contents, external requests or effective service binding proof. Existing perimeter configuration rules are reused for selected configuration sources. Runtime deployment and authorization acceptance remain open.

## Same-document OpenAPI component resolution

The v3 graph schema adds bounded local `components/schemas`, `components/requestBodies` and `components/parameters` references, simple nullable type unions and literal array size review. Remote, recursive, sibling-bearing and unsupported references abstain; unfamiliar schema constraints explicitly block a checked-subset status. Registry v2 snapshots must be regenerated, not silently reused. Full recursive JSON Schema/IDL conformance and runtime serialization are still pending.

## Incremental parse reuse and impact ranking

A bounded request-local Python ParseSession reuses exact-content ASTs across the base and head of CLI diff analysis and across supplementary passes. The graph is still rebuilt with the current revision and all rules re-run; regression tests compare shared-session results with independent full builds. No cross-tenant or persistent source cache is introduced. Reverse impact candidates are ranked by cross-project status and shortest observed graph distance, not a probability or complete transitive risk score. Native incremental parsing, broader graph reuse and historical effects remain open.

## Registered workspace analysis

`veriops deep-system --workspace WORKSPACE_ID --format json --output workspace-report.json` selects only members in the configured local ProjectRegistry namespace, pins their committed revisions before scanning, rejects duplicate roots and enforces combined graph budgets. SARIF is supported. This mode does not accept arbitrary peers or graph-registry writes, fetch remote repositories, execute projects or grant enterprise tenant access. It does not represent a completed tenant-facing workspace API.

## Contract uncertainty and graph schema v4

The v4 snapshot distinguishes multipart/competing body arguments, case-colliding literal headers, request read-only properties and legacy nullable declarations in OpenAPI 3.1. These cases abstain rather than invent a verified request match. Skipped/omitted sources also preclude a checked-subset status. Regenerate earlier graph snapshots in a reviewed private registry. No remote schema access or target requests are made.

## Declared response status review

A literal bound Python HTTP call assigned to a local followed immediately by `return response.json()` is linked to explicit declared 204, 429 and 5xx responses. Diagnostics include the call, provider declaration and decode coordinates. Intervening status handling or complex response lifetime is outside this rule; no execution or general exception-propagation proof is implied.

## Enterprise exact finding handoff

All eligible narrow mutable-default findings (bounded to 100) are selectable. Admin, QA and operator can select a finding from validated completed DeepSystemAnalyzer evidence and queue exact scoped verification. The API binds the source run, project, revision, finding and candidate patch digests; the worker passes the selected target and refuses any mismatched replay or patch. Viewer is read-only. Existing independent revision/image approval, isolated worker configuration, consent and lease/revocation gates are unchanged. No automatic patch application. Legacy candidate queue remains supported without an explicit selected finding.

The worker also regenerates the exact selected candidate patch digest set from committed source before any isolated execution. A different digest, unsupported source, skipped Python files or changed target blocks the job; no implicit fallback. Enterprise regression exercises every operation through all three authorized roles and the durable QA queue; viewer and foreign-tenant denials remain required.

## Native runtime readiness and integration evidence

The previous dedicated CI-only native install caused `tree_sitter_unavailable` in ordinary local and enterprise deployments. Both Docker targets now install a Linux x86_64/aarch64 CPython 3.12 lock before serving, and the native extra installs the same pinned versions for development. A nine-grammar smoke check plus a Z3 UNSAT check gates the image build. `veriops deep-doctor` checks the actual process environment, not package metadata alone. Native test CI uses the 3.13 lock. Reports include observed worker-local adapter readiness, source-located integration checks and an explicit static/runtime distinction. SQL/GraphQL/Protobuf/SCSS/Prisma grammars are not bundled; no full integration or arbitrary application runtime certification is asserted. Other architectures fail explicitly until a platform wheel lock is reviewed. ARM64 package hashes are pinned, but ARM64 application image verification remains open.

The environment doctor reports native parser health. Local DeepSystemAnalyzer results now offer navigation to the reviewed verification workflow and authorized HTTP QA configuration (no automatic execution or target selection). A synthetic loopback HTTP integration test correlates declared integer payload mismatch with a real 422 response and valid payload with a real 200 response. It is fixture evidence only, not a runtime claim about scanned repositories. Both built Docker images must independently pass the native doctor with networking disabled.

## Local workspace integration in the QA Lab

Select an existing Audit workspace and run **Deep workspace integration**. The local API uses the same registered workspace orchestrator as the CLI, pins member revisions, validates a multi-revision evidence envelope and displays source/provider coordinates. This is a static cross-project operation, not a cross-tenant enterprise API. Candidate requests remain bound to a single repository's completed revision-specific report; workspace results are read-only for remediation. No automatic network execution.

## Enterprise workspace queue

Admin, QA and operator can queue Deep workspace integration from a registered group. The client supplies the exact registered member revision set and workspace version; the server validates membership and current registered revisions under tenant scope, then pins them in the existing durable QA queue. Workers revalidate group version, tenant paths and archive state before and after analysis. Evidence is revision-bound and read-only; viewers cannot queue jobs, and no cross-tenant or target runtime execution is granted. The first sorted project is a storage anchor only; all analyzed revisions appear in the result.

## Reviewed immutable runtime plans

`veriops deep-runtime --root REPO --plan PLAN.json --plan-sha256 REVIEWED_SHA256 --confirm-isolated --output evidence.json` runs only an explicitly reviewed test suite in the existing offline Docker runner. The plan binds exact revision, current static report digest, selected finding IDs, adapter, approved immutable image, test paths and expected test IDs. Committed Git blobs are copied directly with object hash validation, not a dirty checkout or Git filters/hooks. Missing/skipped/extra tests and nonzero exits cannot pass. No native fallback; no raw JUnit output. Actual fixture CI exercises HTTP-to-SQLite persistence and rollback in a network-denied container. This is evidence for that reviewed suite, not proof of arbitrary distributed production integrations or a selected finding's repair. Enterprise runtime plans require separate host approval/configuration and are not browser-authorized.

### Accuracy evidence by rule and language

The frozen benchmark now reports separate required rule/language strata (Python, JS, TS, TSX, CSS and declared manifests) and requires all 31 supported strata to meet the existing Wilson recall/negative-failure and coverage thresholds. A renamed project or source file containing identical fixture bytes cannot inflate sample counts. Missing language strata and unresolved classification block observed thresholds. The dataset remains operator supplied: independent reviewer labels and independent evaluation remain mandatory, and newly added rules outside this defined suite do not receive certified accuracy claims. Workspace publication also rechecks membership under database row locks. Malformed runtime JUnit evidence is reported unavailable.

Workspace admission validates group membership before its storage anchor, giving a consistent conflict for a substituted member without disclosing foreign project existence. Both sorted-anchor extremes are covered in the PostgreSQL regression. Browser role tests exercise exact workspace version/revision submission and viewer denial.

## Reviewed runtime UI

Local: connect and authorize the reviewed repository, run Deep system analysis, choose Open reviewed verification workflow (or Reviewed runtime navigation), select the approved plan, confirm isolation and queue. Enterprise: select project/revision on Projects, or navigate from completed Deep system evidence; admin/QA/operator can queue, viewer can inspect. Results are persisted in audit history and downloadable. Host administrators provision read-only plan files under absolute `VERIOPS_RUNTIME_PLAN_DIR/local/PROJECT/<sha256>.json` or `VERIOPS_RUNTIME_PLAN_DIR/enterprise/TENANT/PROJECT/<sha256>.json`; SHA-256 is the exact file-byte digest. Mount this directory read-only into the API and approved worker environment. Configure matching reviewed image IDs; Docker availability on the worker is still required. Browser never supplies a path or arbitrary shell command. Removing a plan prevents new execution and blocks evidence publication if detected during execution. Host maintenance, bootstrap, state restore and arbitrary output paths remain host-only.

## Reviewed command plans

`VERIOPS_COMMAND_PLAN_DIR` points at an absolute host-owned read-only approval tree. Use `local/PROJECT/PLAN_SHA256.json` or `enterprise/TENANT/PROJECT/PLAN_SHA256.json`. Each JSON document has exactly `command`, `revision` (40 hex), `inputs` (fixed slots to SHA-256), and `parameters`. Input files are stored at `inputs/<sha256>` beside the plan. The plan filename is the SHA-256 of its exact bytes. Supported commands: init-guardrails (preview only), ci-check (base full SHA and fail_on), doctor (local only), deep-doctor, verify-provenance (manifest, optional patch), benchmark (dataset, policy), candidate-benchmark (dataset, policy), performance-acceptance (report, policy), deep-benchmark (dataset), deep-archive (archive), scale-profile (files 10–1500), state-recovery-drill (backup; local only). Empty inputs/parameters use `{}`. All inputs are copied to a private temporary directory and verified before dispatch; no arbitrary file paths, shell, target execution or state replacement. Each reviewed result is persisted in audit history; passing a gate is not production certification. Host-level bootstrap, backup creation, service management and candidate approval remain host-managed.

Local state-backup may be provisioned as a reviewed plan with empty inputs/parameters. `VERIOPS_STATE_BACKUP_DIR` must be an existing host-owned private absolute directory. The local worker backs up its audit metadata database only, to a generated non-overwriting filename; no raw database is exposed to the browser. If project registry metadata uses a different database, back it up separately on the host. The local scan queue screen operates the actual durable CLI queue (enqueue, inspect, cancel and work-once); it does not execute target code. Queue job evidence is distinct from audit history.

SQL-DEF-001 through SQL-DEF-007 are included in the frozen benchmark as seven additional SQL strata (38 total required rule/language strata). The SQL bounded tokenizer is not a dialect-complete Tree-sitter grammar. Missing SQL coverage and procedural statements abstain, not true-negative credit. Independent reviewed holdouts remain required. The unified and deep scan outputs use consistent SQL rule IDs and severity.

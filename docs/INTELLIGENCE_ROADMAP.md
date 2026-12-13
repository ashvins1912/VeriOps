# Intelligence roadmap and evaluation protocol

Baseline: main 56907d7d5927f60dad6463aaf109396c80d91022, post-merge CI 49108857091 (nine successful jobs).
This P0 increment retains existing contracts and all mandatory security and verification gates.

| Priority | Deliverable | Status in this candidate |
|---|---|---|
| P0 evaluation | Labeled synthetic positive/negative smoke corpus, TP/FP/FN/TN, per-rule metrics, corpus and policy digests, CLI/UI and CI evidence | Implemented; exact-head QA required |
| P0 optimization | Bounded batched Git blob reader, policy-content cache invalidation, file-local policy result reuse | Implemented; equivalence and launch-count tests |
| P0 ranking | Same-defect alternatives, fixed independent harness, hard-gate elimination, deterministic ranking and abstention | Implemented for existing narrow Python scope |
| P0 broader evaluation | Historical real bug/fix pairs, independent labels, held-out sets, patch correctness and mutation scores | Pending |
| P1 shared semantic index | Multi-language AST/symbol/call/control/data-flow graph, affected-file dependency closure | Pending |
| P1 contracts | Explicit service ownership, OpenAPI schema/auth diff, gateway mappings, typed events/gRPC/GraphQL | Pending |
| P1 model routing | Approved endpoint/credential binding, task-specific model evaluations and local-first data disclosure | Pending |
| P2 parallelism and scale | Isolated bounded workers, job scheduler, p95 and resource profiling, enterprise isolation | Pending |

## Measurement design

1. Label each case by rule and evidence location; use independent review and an untouched holdout set before claiming general accuracy. Include negative examples and unsupported cases.
2. Record precision, recall, F1 and abstention with denominators per language, rule and architecture. Count actual defect-level matches, not duplicate leads or per-line inflation. The initial smoke benchmark measures one target-rule presence per case only.
3. Compare the selected repair against independent hidden behavioral tests, not the generator's explanation. Measure top-1 and top-3 success per defect; report scoped vs full-regression outcomes separately. Require exact RED, preserved tests and no new HIGH/BLOCKER leads.
4. Measure cold/warm and incremental p50/p95 latency, peak RSS, Git subprocess count and source files evaluated on fixed commits. Do not equate subprocess reduction with end-to-end speedup.
5. Proposed goals, not achieved claims: precision >=95% and recall >=90% on declared supported held-out rules; 3–5x incremental speed on small changes if measured; all mandatory gates pass for every verified patch.

## Future design decisions

A shared semantic index must version parser, policy, schema and source inputs; cross-file rules need dependency-aware invalidation. Current cache is file-local only. Do not cache raw private source, secrets or prompts on disk. Use explicit tenant/project scopes and resource bounds. Parallel workers require isolated environments and independently measured resource budgets. Model routing must never send the global provider key to an arbitrary selected origin. Retain human review and fail closed on missing mandatory evidence.

The current tournament cannot assert broad semantic equivalence, performance improvement or calibrated confidence. Its ranking is lexicographic because all eligible alternatives have equal scoped evidence. Weighted quality ranking requires actual independent measurements.

## P1/P2 implementation increment

| Area | Implemented scope | Outstanding |
|---|---|---|
| Semantic index | Revision-bound Python top-level symbols, imports, direct call candidates, old/new dependency impact | Compiler-backed Java/TS, full CFG, cross-language dataflow, shared incremental parse index |
| Contract compatibility | Direct OpenAPI operation and schema changes; explicit flat producer/consumer workspace declarations | Native Kafka schema, protobuf and GraphQL compatibility, gateway inference, runtime proof |
| AI routing | Separate operator-owned endpoint/key configuration for provider overrides; comparable offline model evaluation recommendation | Independent live model benchmark and automatic task-aware context routing |
| Verification | Local maximum two scoped candidate workers; fixed negative controls | General mutation testing, distributed resource scheduler and full regression test optimization |
| Performance | Measured cold/warm static scan wall time, process CPU time, cache payload | Large-repository benchmarks, peak RSS, enterprise capacity and independent validation |

Impacted-test suggestions never waive a mandatory full regression gate. No external service is contacted by the new static audits. All new claims require exact-head CI and recorded measurements. No general accuracy or production readiness claim is made.

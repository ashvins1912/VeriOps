# VeriOps v5 cyber-defense architecture and Wave 0 contract

## Boundaries and lifecycle

The v5 specification enumerates 17 modules across five planes. Existing
static analyzers remain compatible; the runtime v1 wire contract is separate
from historical finding identities. T-01 integration is still required. This
branch implements the contract boundary, not an autonomous production shield.

```mermaid
flowchart TD
  S[Committed source and reviewed IaC] --> P1
  IDE[IDE proposed diff] --> P2
  subgraph P1[Plane 1: intelligence]
    L[Entity lineage graph]
    R[Reachability and taint] 
    L --> R
  end
  subgraph P2[Plane 2: prevention]
    M[MCP invariants and proposed diff review]
    C[Package provenance and isolated sandbox]
    Q[Crypto agility audit]
  end
  P1 --> B[Revision-bound evidence bus]
  P2 --> B
  subgraph P3[Plane 3: verification lab]
    D[Contract and standards]
    P[Privacy and compliance]
    T[Transport security]
    A[Approved synthetic adversarial fixtures]
    Z[Rollout compatibility]
  end
  B --> P3
  P3 --> E[Immutable evidence store and original probe identity]
  subgraph P4[Plane 4: controlled remediation]
    G[Blast radius and guardrails]
    V[Isolated RED / PATCH / GREEN]
    H[Signed release acceptance]
    G --> V --> H
  end
  E --> P4
  H --> K[Independent approval and signature verification]
  K --> J[Durable generation and scope state]
  subgraph P5[Plane 5: runtime assurance]
    W[Virtual patch policy adapter]
    F[Behavioral twin observation]
    Y[Deception signal review]
    I[Agent tool and tenant policy]
    N[Sanitized incident regression reference]
  end
  J --> P5
  P5 --> X[Bounded redacted runtime observations]
  X --> B
  X --> P3
```

Trust boundaries: untrusted repository bytes and proposed edits never execute
inside the control plane; test execution uses separately approved isolated
fixtures; runtime observations are not trusted just because a collector labels
them as critical. The evidence bus, storage, signing service and gateway/kernel
adapters in the diagram are integration targets, not deployed infrastructure.

## Wave 0 runtime wire contracts

- `src/veriops/runtime_contracts.py`: frozen Pydantic v2 models, strict fields,
  bounded bytes and collections, tagged payload union, source/deployment/
  service/tenant scope, Ed25519 verification, SHA-256 digest and lifetime checks.
- `frontend/src/contracts/runtime.ts`: matching readonly serialized wire shapes.
  The current React dashboard is JavaScript; these interfaces do not constitute
  a TypeScript migration or front-end runtime validation.
- `contract_schema()`: authoritative generated Draft 2020-12 schema.
  Generate the standalone JSON artifact with
  `python -m veriops.runtime_contracts > runtime-contracts.schema.json`.
- `tests/test_runtime_contracts.py`: test keys generated only in memory, valid
  signatures, tamper/expiry/rollback/context negative controls, schema validation,
  exact paths, default deny, evidence identity and permission bounds.

Install the opt-in runtime contract dependencies using the reviewed platform
lock in CI, or `python -m pip install '.[runtime-defense]'` for development.
Never insert unreviewed package versions in a production image.

## Signature protocol

The signature message is the ASCII domain prefix
`VeriOps/runtime-policy/v1` followed by a NUL byte and canonical JSON of the
entire PolicyDocument. JSON keys are sorted, ASCII escaped, compact separators
are used, and nonfinite numbers are rejected. The document digest is the SHA-256
of that exact message. Ed25519 verification uses a separately trusted key
record bound to purpose, deployment, service and tenant. The verifier also
requires an expected scope, exact policy identity, minimum generation and
trusted clock. Maximum signed document lifetime is 24 hours.

This is not RFC 8785/JCS, SLSA provenance, a signing service, or proof of a
policy's correctness. Never accept the trusted signer from the candidate wire
document. The enforcement integration must persist highest accepted generation
and digest atomically, reject conflicting same-generation updates, enforce key
revocation, replay controls and expiry, and provide explicit emergency rollback
with new signed generation. Sign only after independent approval.

## Parallel worker ownership after contract verification

| Task | Owned modules | Required upstream |
|---|---|---|
| T-17 | lineage_graph_engine and tests | T-16 |
| T-19 | MCP adapter and tests | T-16, T-17 |
| T-20 | package provenance/sandbox adapter and tests | T-16 |
| T-21 | crypto-agility auditor and tests | T-16 |
| T-24 | perimeter analyzer and tests | T-16 |
| T-29 | agentic shield and tests | T-16 |
| T-18/T-22/T-23/T-25 | reachability, contract, privacy, synthetic QA | T-17 and relevant upstream |
| T-26/T-27/T-28/T-30 | virtual patch lifecycle, twin evaluation, deception, incident loop | T-16 and relevant upstream |
| T-31 | measured runtime performance | T-26 through T-30 |

Parallel workers own disjoint files and may not modify shared contracts without
coordinated schema-version review. Existing T-01 through T-15 branches still need
exact revision reconciliation, security remediation and integrated verification.

## Safety and acceptance

No active attack payload generator, live endpoint mutation, session revocation,
container quarantine, kernel hook or automatic gateway deployment is installed by
Wave 0. Only synthetic fixtures and authorized disposable environments may be
used during development. Static findings and signed policy objects are not
runtime proof. Honeytoken access requires context and review; it is not certain
attacker attribution. Exact-path and network strings require adapter-level
namespace, DNS/IP and symlink identity verification before enforcement.

RuntimeFinding references evidence by digest and probe identity; evidence bytes
must be independently verified by the evidence store. The release attestation
model is a reference envelope, not actual SLSA provenance or release approval.
The virtual patch model represents a bounded exact-route deny proposal, not a
generated exploit signature or executable WAF rule. Its impact requires review.

The six requested end-to-end defense scenarios remain acceptance tests to
implement, including authorized synthetic mutation controls, deployment-skew
tests, signed policy verification, patch lifecycle and actual measured runtime
behavior. The less-than-5-ms p99 target is unmeasured and must be benchmarked
at the real enforcement boundary, including serialization, policy lookup and
concurrency. No automatic production approval may derive from contract tests.

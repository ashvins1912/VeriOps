# T-20 — Supply-chain shield

This module is an offline, revision-bound review of selected dependency locks,
with an independent artifact review-signature verifier. It does not replace
OSV, Trivy, SBOM generation, the existing hash-wheel gate or production release
acceptance. A clean structural review does not establish dependency safety.

## API

```python
from veriops.supply_chain_shield import audit, verify_artifact_bytes
report = audit(
    repository_root, base_commit, candidate_commit,
    npm_dirs=("frontend",),
    python_locks=("constraints/ci-linux-py3.12-hashed.txt",),
)
```

Both revisions must be actual immutable commits. Only committed source is read;
dirty files do not affect results. The selected npm v3 lock must match the root
manifest's dependency declarations, contain direct package entries, and use
exact public registry package/version paths and canonical SHA-512 integrity.
Exact direct three-component version pins must match the lock. General
semver range satisfaction is not evaluated. Python requirements must have exact
versions and one to sixteen explicit SHA-256 hashes; unsupported forms and
missing locks are incomplete evidence. Maven and Go manifests discovered in
scope remain explicitly unsupported. Python package origin is not inferred
from its hash.

Changes include added/removed/replaced entries and same-version artifact hash
drift. Root npm lifecycle script names and hashes, transitive lock
hasInstallScript flags and explicit setup.py cmdclass call sites are review leads.
No source scripts are executed by this analyzer; no raw script contents are
exported. Lock metadata does not establish the absence of hooks. Repository-wide
ecosystem discovery, transitive artifact inspection, typosquatting, publisher
history and upstream transparency-log verification remain future work.

Use verify_artifact_bytes with the reviewed lock entry and local artifact
bytes (maximum 32 MiB). It recomputes the recorded hash, without extracting,
installing or contacting a registry. verify_reviewed_provenance additionally
requires an independent Ed25519 public key and issuer, an exact revision,
a canonical statement bound to ecosystem/name/version/algorithm/artifact digest,
and a detached signature over the domain prefix
VeriOps/dependency-review/v1 followed by NUL and canonical JSON. This is a
review attestation, not proof of publisher identity or SLSA provenance.

## Synthetic behavioral test

scripts/supply_chain_synthetic_qa.py accepts only an immutable revision string.
It constructs one fixed inert package inside a disposable Docker container,
packs it offline, installs the local archive offline, and observes a marker
written by its built-in postinstall hook. The caller cannot provide package
bytes, scripts, commands or targets. The reviewed Node base image is fetched
separately before the container is created. The container is run as nonroot
with network none, read-only root, no host binds, no added capabilities, all
capabilities dropped, no-new-privileges, bounded memory/CPU/PIDs, and a temporary
filesystem. The harness verifies container configuration before execution,
checks the synthetic marker and loopback-only interface inventory, then removes
the disposable container.

The dedicated workflow uploads the observed package hash, fixed fixture
program hash, actual image identity, observed marker, network interface
inventory and a checksummed evidence receipt. It does not run unreviewed
packages, contact external endpoints from the sandbox or access live credentials.
Docker isolation and the observed fixture are not a microVM or syscall-monitor
validation, nor a general malware detector.

## Run tests

```bash
python -m pytest -q tests/test_supply_chain_shield.py
```

The isolated branch CI runs the synthetic Docker fixture separately. The
existing strict security workflow is untouched and must still pass before
any release. No scanner exemption or waiver is introduced.
